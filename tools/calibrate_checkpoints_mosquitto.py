#!/usr/bin/env python3
"""Hyperparameter calibration experiment on Mosquitto.

Evaluates 5 checkpoints for the utility formula parameters (gamma, mu)
against Mosquitto to find the configuration that maximizes mutation energy
on expected complex fields (e.g. Topic in PUBLISH, Topic/TopicNums in SUBSCRIBE).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import MQSpecFuzz
from MQSpecFuzz import MQSpecFuzzer, config
from tools.run_packet_energy_diagnostic import (
    configure_diagnostic,
    run_target_round,
    summarize_target,
    write_json,
)

CHECKPOINTS = [
    {"name": "CP-1", "gamma": 1.0, "mu": 1.00, "desc": "Linear penalty, unweighted credit"},
    {"name": "CP-2", "gamma": 2.0, "mu": 0.50, "desc": "Quadratic penalty, half credit"},
    {"name": "CP-3", "gamma": 4.0, "mu": 0.25, "desc": "Quartic penalty, balanced credit (Default)"},
    {"name": "CP-4", "gamma": 6.0, "mu": 0.10, "desc": "Sextic penalty, weak credit"},
    {"name": "CP-5", "gamma": 8.0, "mu": 0.05, "desc": "Octic penalty, minimal credit"},
]

DEFAULT_TARGETS = ["PUBLISH", "SUBSCRIBE"]


def run_checkpoint(checkpoint: dict, targets: list[str], rounds: int, broker_cmd: str, base_dir: Path) -> dict:
    name = checkpoint["name"]
    gamma = checkpoint["gamma"]
    mu = checkpoint["mu"]
    run_dir = base_dir / name
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "crash_pcap").mkdir(exist_ok=True)
    (run_dir / "dos_pcap").mkdir(exist_ok=True)

    configure_diagnostic(run_dir, broker_cmd)
    fuzzer = MQSpecFuzzer(
        start_broker=True,
        run_dir=str(run_dir),
        broker_cmd=broker_cmd,
        allow_existing_broker=False,
    )
    # Set hyperparameter checkpoint
    fuzzer.parameter_mutation_space.energy_model_settings["interruption_penalty_gamma"] = gamma
    fuzzer.parameter_mutation_space.energy_model_settings["interruption_sensitivity"] = mu

    results = {
        "checkpoint": checkpoint,
        "targets": targets,
        "rounds": rounds,
        "energies": {},
    }
    try:
        for target in targets:
            counters = {
                "ok": 0,
                "setup_failed": 0,
                "response_code_0": 0,
                "response_code_-1": 0,
                "response_code_1": 0,
                "exceptions": 0,
            }
            for i in range(1, rounds + 1):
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

            results["energies"][target] = dict(fuzzer.parameter_mutation_space.ms_parameters_energy[target])
    finally:
        fuzzer.safe_exit()

    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=300)
    parser.add_argument("--targets", nargs="+", default=DEFAULT_TARGETS)
    parser.add_argument("--broker-cmd", default="/home/wpczoe/Project/mqueez_experiment/experiment/brokers/mosquitto-2.0.18/run-local.sh")
    parser.add_argument("--out-dir", default=str(ROOT / "data" / "runs" / f"calibration_{datetime.now().strftime('%Y%m%d_%H%M%S')}"))
    args = parser.parse_args()

    base_dir = Path(args.out_dir)
    base_dir.mkdir(parents=True, exist_ok=True)

    all_cp_results = []
    print(f"Starting calibration sweep across {len(CHECKPOINTS)} checkpoints, rounds={args.rounds} per target...", flush=True)

    for cp in CHECKPOINTS:
        t0 = time.time()
        print(f"\n--- Running {cp['name']} (gamma={cp['gamma']}, mu={cp['mu']}) ---", flush=True)
        res = run_checkpoint(cp, args.targets, args.rounds, args.broker_cmd, base_dir)
        elapsed = time.time() - t0
        res["elapsed_seconds"] = elapsed
        all_cp_results.append(res)

        print(f"Done in {elapsed:.1f}s:", flush=True)
        for target, en in res["energies"].items():
            top_field = max(en, key=en.get)
            print(f"  {target}: top={top_field} ({en[top_field]:.3f}) | full={en}", flush=True)

    summary_file = base_dir / "calibration_summary.json"
    write_json(summary_file, all_cp_results)
    print(f"\nAll checkpoints completed! Summary saved to {summary_file}", flush=True)


if __name__ == "__main__":
    main()

