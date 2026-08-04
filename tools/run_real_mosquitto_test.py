#!/usr/bin/env python3
"""Run a long real-broker MQSpecFuzz test against Mosquitto.

The runner intentionally uses MQSpecFuzz.py as the only fuzzing entrypoint.
It prepares a repo-local Mosquitto config/password file, starts/restarts the
broker through MQSpecFuzzer, and stores all long-run artifacts under a single
data/runs/<timestamp>/ directory.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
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


def prepare_mosquitto_runtime() -> Path:
    runtime_dir = ROOT / "runtime" / "mosquitto"
    runtime_dir.mkdir(parents=True, exist_ok=True)

    src_pwfile = ROOT / "dockers" / "mosquitto" / "ubuntu_mosquitto205" / "pwfile.example"
    dst_pwfile = runtime_dir / "pwfile.example"
    if not dst_pwfile.exists():
        shutil.copy(src_pwfile, dst_pwfile)

    mos_conf = runtime_dir / "mos.conf"
    mos_conf.write_text(
        "\n".join(
            [
                "# MQSpecFuzz local Mosquitto runtime config",
                "listener 1883 127.0.0.1",
                "allow_anonymous false",
                f"password_file {dst_pwfile}",
                "persistence false",
                "log_dest stdout",
                "connection_messages true",
                "log_type error",
                "log_type warning",
                "log_type notice",
                "",
            ]
        )
    )
    return mos_conf


def configure_for_run(
    run_dir: Path,
    broker_cmd: str,
    expect_response_mode: str = "protocol",
    reward_no_feedback_empty: bool = False,
) -> None:
    config["sut-info"]["host"] = "127.0.0.1"
    config["sut-info"]["port"] = "1883"
    config["sut-info"]["user"] = "test1"
    config["sut-info"]["password"] = "testpassword"
    config["sut-info"]["version"] = 5
    config["mqtt_broker_start_cmd"] = broker_cmd
    config["fuzzing_setting"]["enable_save_response_to_csv"] = False
    config["time_settings"]["timeout_limit"] = max(0.25, config["time_settings"].get("timeout_limit", 0.25))
    config["time_settings"]["broker_start_delay"] = min(config["time_settings"].get("broker_start_delay", 1), 1)
    config["mutation-settings"]["expect_response_mode"] = expect_response_mode
    config["mutation-settings"]["reward_no_feedback_empty"] = reward_no_feedback_empty
    config["crash_pcap_path"] = str(run_dir / "crash_pcap")
    config["dos_pcap_path"] = str(run_dir / "dos_pcap")
    config["crash_log_file"] = str(run_dir / "legacy_crash.log")
    config["dos_log_file"] = str(run_dir / "legacy_dos.log")
    config["compliance_response_path"] = str(run_dir / "response.csv")
    config["error_response_log"] = str(run_dir / "error_response.log")
    config["error_response_count"] = str(run_dir / "error_counter.log")

    # MQSpecFuzz imports this dict as a module global, but make the assignment
    # explicit for clarity if this runner is reused from another context.
    MQSpecFuzz.config = config


def write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, default=str, ensure_ascii=False))


def log_runner(run_dir: Path, event: str, **fields) -> None:
    record = {
        "time": datetime.now().isoformat(),
        "event": event,
        **fields,
    }
    line = json.dumps(record, default=str, ensure_ascii=False)
    print(line, flush=True)
    with (run_dir / "runner.log").open("a") as f:
        f.write(line + "\n")


def snapshot_stats(run_dir: Path, fuzzer: MQSpecFuzzer, started_at: float, final: bool = False) -> dict:
    stats = {
        "final": final,
        "elapsed_seconds": time.time() - started_at,
        "rounds": fuzzer.Fuzzing_Var.fuzz_iter_count,
        "sent_packets": fuzzer.Fuzzing_Var.sent_packets,
        "crashes": fuzzer.Fuzzing_Var.crash_count,
        "dos_count": fuzzer.Fuzzing_Var.dos_count,
        "total_protocol_error": fuzzer.Fuzzing_Var.total_protocol_error,
        "unexpected_responses": fuzzer.unexpected_testcase,
        "counters": fuzzer.Fuzzing_Var.counter,
        "mutation_energy": fuzzer.parameter_mutation_space.ms_parameters_energy,
        "mutation_energy_stats": fuzzer.parameter_mutation_space.energy_update_stats,
    }
    write_json(run_dir / "stats.json", stats)
    return stats


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--hours", type=float, default=12.0)
    parser.add_argument("--broker-cmd", default=None)
    parser.add_argument("--run-dir", default=None)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--stats-interval", type=float, default=1800.0)
    parser.add_argument("--allow-existing-broker", action="store_true")
    parser.add_argument(
        "--expect-response-mode",
        choices=["protocol", "paired"],
        default="protocol",
        help="protocol waits according to MQTT semantics; paired reproduces old ICM-pair-only behavior",
    )
    parser.add_argument(
        "--reward-no-feedback-empty",
        action="store_true",
        help="reproduce old energy feedback: empty response increases energy even when no response was expected",
    )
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
    broker_exe = broker_cmd.split()[0]
    if not Path(broker_exe).exists() and shutil.which(broker_exe) is None:
        docker_path = shutil.which("docker")
        if docker_path is not None:
            log_note = (
                f"broker executable '{broker_exe}' not found; docker is available, "
                "but no prebuilt image was specified. Provide --broker-cmd for docker if needed."
            )
        else:
            log_note = f"broker executable '{broker_exe}' not found and docker is not available in PATH"
        print(log_note, file=sys.stderr)
        return 2

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = Path(args.run_dir) if args.run_dir else ROOT / "data" / "runs" / timestamp
    run_dir.mkdir(parents=True, exist_ok=True)
    for sub in ["crash_pcap", "dos_pcap"]:
        (run_dir / sub).mkdir(exist_ok=True)

    configure_for_run(
        run_dir,
        broker_cmd,
        expect_response_mode=args.expect_response_mode,
        reward_no_feedback_empty=args.reward_no_feedback_empty,
    )
    write_json(run_dir / "effective_config.json", config)
    log_runner(run_dir, "runner_start", hours=args.hours, broker_cmd=broker_cmd, run_directory=str(run_dir))

    fuzzer = None
    started_at = time.time()
    next_stats = started_at
    end_at = started_at + args.hours * 3600
    try:
        fuzzer = MQSpecFuzzer(
            start_broker=True,
            run_dir=str(run_dir),
            broker_cmd=broker_cmd,
            allow_existing_broker=args.allow_existing_broker,
        )
        while time.time() < end_at:
            try:
                fuzzer.start_fuzzing()
            except FunctionTimedOut:
                log_runner(run_dir, "round_timeout", round=fuzzer.Fuzzing_Var.fuzz_iter_count)
            except Exception as exc:
                log_runner(
                    run_dir,
                    "round_exception",
                    round=fuzzer.Fuzzing_Var.fuzz_iter_count if fuzzer else None,
                    error=repr(exc),
                    traceback=traceback.format_exc(limit=10),
                )

            now = time.time()
            if now >= next_stats:
                stats = snapshot_stats(run_dir, fuzzer, started_at)
                log_runner(run_dir, "stats", **stats)
                next_stats = now + args.stats_interval

        stats = snapshot_stats(run_dir, fuzzer, started_at, final=True)
        log_runner(run_dir, "runner_finished", **stats)
        return 0
    finally:
        if fuzzer is not None:
            fuzzer.safe_exit()


if __name__ == "__main__":
    raise SystemExit(main())
