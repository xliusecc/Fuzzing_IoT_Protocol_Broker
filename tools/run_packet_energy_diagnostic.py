#!/usr/bin/env python3
"""Per-packet online mutation-energy diagnostic against Mosquitto.

This runner intentionally keeps the mutation model neutral: no semantic priors
and no per-field caps/floors.  It exercises one target client packet per round
and records which online feedback actually updates mutation energy.
"""

from __future__ import annotations

import argparse
import binascii
import json
import random
import socket
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import MQSpecFuzz
from MQSpecFuzz import FunctionTimedOut, MQSpecFuzzer, config
from tools.run_real_mosquitto_test import configure_for_run, prepare_mosquitto_runtime

DEFAULT_TARGETS = ["CONNECT", "PUBLISH", "SUBSCRIBE", "UNSUBSCRIBE", "PUBREL", "DISCONNECT"]


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str, ensure_ascii=False))


def configure_diagnostic(run_dir: Path, broker_cmd: str) -> None:
    configure_for_run(
        run_dir,
        broker_cmd,
        expect_response_mode="protocol",
        reward_no_feedback_empty=False,
    )
    config["mutation-settings"]["parameter_mutation_rate"] = 1.0
    config["mutation-settings"]["parameter_constraint_mutation_rate"] = 0.0
    config["mutation-settings"]["sequence_mutation_rate"] = 0.0
    config["mutation-settings"]["parameter_mutator_select_rate"]["single_radamsa_mutator"] = 1.0
    config["mutation-settings"]["parameter_mutator_select_rate"]["multiple_radamsa_mutator"] = 0.0
    config["mutation-settings"]["parameter_mutator_select_rate"]["add_fields"] = 0.0
    config["fuzzing_setting"]["enable_save_response_to_csv"] = False
    # Keep diagnostics from restarting merely because intentionally invalid
    # packets caused many protocol-level disconnects.
    config["protect_for_overload"] = max(1000000, int(config.get("protect_for_overload", 100)))
    MQSpecFuzz.config = config


def set_parameter_mutation(enabled: bool) -> None:
    config["mutation-settings"]["parameter_mutation_rate"] = 1.0 if enabled else 0.0
    config["mutation-settings"]["parameter_constraint_mutation_rate"] = 0.0
    config["mutation-settings"]["parameter_mutator_select_rate"]["single_radamsa_mutator"] = 1.0
    config["mutation-settings"]["parameter_mutator_select_rate"]["multiple_radamsa_mutator"] = 0.0
    config["mutation-settings"]["parameter_mutator_select_rate"]["add_fields"] = 0.0


def reset_mutation_marker(fuzzer: MQSpecFuzzer) -> None:
    fuzzer.parameter_mutation_space.current_mutate_var = {
        "status": False,
        "packet": None,
        "parameter": None,
        "event": None,
    }


def packet_constraint(packet_name: str, qos=1) -> dict:
    return {
        "Object": "CLIENT",
        "Mode": "compliance",
        "Qos": qos,
        "PacketInfo": packet_name,
    }


def prepare_round_state(fuzzer: MQSpecFuzzer, qos=1) -> None:
    fuzzer.terminal_fuzzing_flag = False
    fuzzer.Fuzzing_Var.current_pkt_bytearray = b""
    fuzzer.Fuzzing_Var.current_pkt_hex = ""
    fuzzer.Fuzzing_Var.current_response_pkt = ""
    fuzzer.Fuzzing_Var.this_round_pkt_hex = ""
    fuzzer.Fuzzing_Var.fuzz_iter_count += 1
    fuzzer.Fuzzing_Var.total_fuzzing_times += 1
    fuzzer.Phase_State_Var["Pkt_Parameter_Dict"] = {}
    fuzzer.Socket_Var["ClientId"] = fuzzer.generate_mqtt_id("ClientId")
    fuzzer.set_phase_state_var(qos)
    reset_mutation_marker(fuzzer)


def open_socket() -> socket.socket:
    sock = socket.create_connection(
        (config["sut-info"]["host"], int(config["sut-info"]["port"])),
        timeout=max(1.0, config["time_settings"].get("timeout_limit", 0.25) * 10),
    )
    sock.settimeout(max(1.0, config["time_settings"].get("timeout_limit", 0.25) * 10))
    return sock


def ensure_broker(fuzzer: MQSpecFuzzer, reason="diagnostic") -> None:
    proc = fuzzer.Fuzzing_Var.current_proc
    if proc is not None and proc.poll() is not None:
        fuzzer.restart_broker(reason=reason)


def generate_packet_hex(fuzzer: MQSpecFuzzer, packet_name: str, mutate: bool, qos=1) -> str:
    set_parameter_mutation(mutate)
    if not mutate:
        reset_mutation_marker(fuzzer)
    try:
        return fuzzer.gain_packet(packet_constraint(packet_name, qos=qos), response_constraint=None)
    except FunctionTimedOut:
        raise
    except Exception:
        if mutate and fuzzer.parameter_mutation_space.current_mutate_var["status"]:
            fuzzer.parameter_mutation_space.current_mutate_var["event"] = -1
        raise
    finally:
        if not mutate:
            reset_mutation_marker(fuzzer)


def send_packet(fuzzer: MQSpecFuzzer, sock: socket.socket, packet_hex: str, expect_response: bool) -> int:
    fuzzer.Fuzzing_Var.current_pkt_hex = packet_hex
    fuzzer.Fuzzing_Var.current_pkt_bytearray = binascii.unhexlify(packet_hex)
    fuzzer.Fuzzing_Var.this_round_pkt_hex += packet_hex
    response_code = fuzzer.send_and_recv(
        sock,
        sleep_time=config["time_settings"].get("sleep_time", 0.02),
        delay_time=config["time_settings"].get("timeout_limit", 0.25),
        expect_response=expect_response,
    )
    fuzzer.Fuzzing_Var.sent_packets += 1
    return response_code


def send_generated_packet(
    fuzzer: MQSpecFuzzer,
    sock: socket.socket,
    packet_name: str,
    mutate: bool,
    qos=1,
    expect_response: bool | None = None,
) -> int:
    packet_hex = generate_packet_hex(fuzzer, packet_name, mutate=mutate, qos=qos)
    if expect_response is None:
        if packet_name == "PUBLISH":
            expect_response = fuzzer.publish_hex_expects_response(packet_hex)
        else:
            expect_response = fuzzer.packet_expects_response(packet_name, qos, None)
    return send_packet(fuzzer, sock, packet_hex, expect_response=expect_response)


def parse_target_feedback(fuzzer: MQSpecFuzzer, response_code: int, expect_response: bool) -> None:
    if fuzzer.parameter_mutation_space.current_mutate_var["status"] is True:
        fuzzer.parameter_mutation_space.parse_response(
            response_code,
            fuzzer.Fuzzing_Var.current_response_pkt,
            expect_response=expect_response,
            reward_no_feedback_empty=False,
            network_error=fuzzer.last_network_error,
        )


def run_target_round(fuzzer: MQSpecFuzzer, target: str) -> dict:
    q = 2 if target == "PUBREL" else 1
    prepare_round_state(fuzzer, qos=q)
    result = {
        "ok": False,
        "setup_failed": False,
        "target_response_code": None,
        "target_expect_response": None,
        "error": None,
    }
    sock = None
    try:
        ensure_broker(fuzzer, reason="before_round")
        sock = open_socket()

        if target == "CONNECT":
            expect_response = True
            response_code = send_generated_packet(
                fuzzer, sock, "CONNECT", mutate=True, qos="Any", expect_response=expect_response)
            parse_target_feedback(fuzzer, response_code, expect_response)
            result.update(ok=True, target_response_code=response_code, target_expect_response=expect_response)
            return result

        # Stable non-mutated CONNECT setup for all non-CONNECT target packets.
        setup_code = send_generated_packet(
            fuzzer, sock, "CONNECT", mutate=False, qos="Any", expect_response=True)
        if setup_code != 0:
            result["setup_failed"] = True
            result["error"] = f"CONNECT setup failed: {setup_code}"
            return result

        if target == "PUBREL":
            # Establish a QoS2 inflight PUBLISH so PUBREL is meaningful.
            pub_code = send_generated_packet(
                fuzzer, sock, "PUBLISH", mutate=False, qos=2, expect_response=True)
            if pub_code != 0:
                result["setup_failed"] = True
                result["error"] = f"QoS2 PUBLISH setup failed: {pub_code}"
                return result

        expect_response = None
        response_code = send_generated_packet(
            fuzzer, sock, target, mutate=True, qos=q, expect_response=expect_response)
        if target == "PUBLISH":
            actual_expect_response = fuzzer.publish_hex_expects_response(fuzzer.Fuzzing_Var.current_pkt_hex)
        else:
            actual_expect_response = fuzzer.packet_expects_response(target, q, None)
        parse_target_feedback(fuzzer, response_code, actual_expect_response)
        result.update(ok=True, target_response_code=response_code, target_expect_response=actual_expect_response)
        return result
    except Exception as exc:
        result["error"] = repr(exc)
        # If generation failed after marking a target mutation, attribute a
        # decrease and reset the marker so the next round is clean.
        if fuzzer.parameter_mutation_space.current_mutate_var["status"] is True:
            try:
                fuzzer.parameter_mutation_space.current_mutate_var["event"] = -1
                fuzzer.parameter_mutation_space.parse_response(
                    -1, "", expect_response=True, reward_no_feedback_empty=False,
                    network_error=fuzzer.last_network_error)
            except Exception:
                pass
        fuzzer.log_event("packet_energy_round_error", target=target, error=repr(exc), traceback=traceback.format_exc(limit=5))
        return result
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def summarize_target(fuzzer: MQSpecFuzzer, target: str, target_counters: dict) -> dict:
    return {
        "target": target,
        "target_counters": target_counters,
        "energy": fuzzer.parameter_mutation_space.ms_parameters_energy.get(target, {}),
        "energy_stats": fuzzer.parameter_mutation_space.energy_update_stats.get(target, {}),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=10000)
    parser.add_argument("--targets", nargs="+", default=DEFAULT_TARGETS)
    parser.add_argument("--broker-cmd", default=None)
    parser.add_argument("--run-dir", default=None)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--progress-interval", type=int, default=1000)
    parser.add_argument("--allow-existing-broker", action="store_true")
    args = parser.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    mos_conf = prepare_mosquitto_runtime()
    local_mosquitto = ROOT / "runtime" / "mosquitto" / "mosquitto.sh"
    if args.broker_cmd:
        broker_cmd = args.broker_cmd
    elif local_mosquitto.exists():
        broker_cmd = f"{local_mosquitto} -c {mos_conf}"
    else:
        broker_cmd = f"mosquitto -c {mos_conf}"

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = Path(args.run_dir) if args.run_dir else ROOT / "data" / "runs" / f"packet_energy_{timestamp}"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "crash_pcap").mkdir(exist_ok=True)
    (run_dir / "dos_pcap").mkdir(exist_ok=True)

    configure_diagnostic(run_dir, broker_cmd)
    write_json(run_dir / "effective_config.json", config)

    started_at = time.time()
    fuzzer = MQSpecFuzzer(
        start_broker=True,
        run_dir=str(run_dir),
        broker_cmd=broker_cmd,
        allow_existing_broker=args.allow_existing_broker,
    )
    all_results = {
        "started_at": datetime.now().isoformat(),
        "rounds_per_target": args.rounds,
        "targets": args.targets,
        "broker_cmd": broker_cmd,
        "fixes": {
            "expect_response_mode": config["mutation-settings"].get("expect_response_mode"),
            "reward_no_feedback_empty": config["mutation-settings"].get("reward_no_feedback_empty"),
        },
        "per_target": {},
    }

    try:
        for target in args.targets:
            if target not in fuzzer.parameter_mutation_space.ms_parameters_energy:
                print(f"skip target without mutation energy: {target}", flush=True)
                continue
            print(f"start target={target} rounds={args.rounds}", flush=True)
            counters = {
                "ok": 0,
                "setup_failed": 0,
                "response_code_0": 0,
                "response_code_-1": 0,
                "response_code_1": 0,
                "exceptions": 0,
            }
            for i in range(1, args.rounds + 1):
                res = run_target_round(fuzzer, target)
                if res["ok"]:
                    counters["ok"] += 1
                if res["setup_failed"]:
                    counters["setup_failed"] += 1
                if res["error"] and not res["setup_failed"]:
                    counters["exceptions"] += 1
                code = res["target_response_code"]
                if code in [0, -1, 1]:
                    counters[f"response_code_{code}"] += 1

                if args.progress_interval and i % args.progress_interval == 0:
                    all_results["per_target"][target] = summarize_target(fuzzer, target, counters)
                    all_results["elapsed_seconds"] = time.time() - started_at
                    write_json(run_dir / "packet_energy_summary.json", all_results)
                    print(
                        json.dumps({
                            "target": target,
                            "round": i,
                            "counters": counters,
                            "energy": fuzzer.parameter_mutation_space.ms_parameters_energy[target],
                        }, ensure_ascii=False),
                        flush=True,
                    )

            all_results["per_target"][target] = summarize_target(fuzzer, target, counters)
            all_results["elapsed_seconds"] = time.time() - started_at
            write_json(run_dir / "packet_energy_summary.json", all_results)

        all_results["finished_at"] = datetime.now().isoformat()
        all_results["elapsed_seconds"] = time.time() - started_at
        all_results["fuzzer_counters"] = fuzzer.Fuzzing_Var.counter
        all_results["sent_packets"] = fuzzer.Fuzzing_Var.sent_packets
        all_results["crashes"] = fuzzer.Fuzzing_Var.crash_count
        all_results["dos_count"] = fuzzer.Fuzzing_Var.dos_count
        write_json(run_dir / "packet_energy_summary.json", all_results)
        print(json.dumps(all_results, indent=2, default=str, ensure_ascii=False), flush=True)
        return 0
    finally:
        fuzzer.safe_exit()


if __name__ == "__main__":
    raise SystemExit(main())
