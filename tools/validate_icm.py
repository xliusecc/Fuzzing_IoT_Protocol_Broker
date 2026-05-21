#!/usr/bin/env python3
"""Offline validation for MQSpecFuzz constraint/ICM plumbing.

This script intentionally does not start a broker and does not import/use the
legacy mpfuzzer.py entrypoint.  It checks:
  1. JSON constraint schema shape.
  2. ICM construction and raw traversal.
  3. MQSpecFuzz trigger-to-request/response matching.
  4. Offline client packet instantiation.
  5. One dry-run application of every field and sequence constraint.
"""

from __future__ import annotations

import copy
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from libs.IPM_Packet import MQTT_Interprocedual
from libs.Mutation_Operator import Parameter_Operator, Sequence_Operator
from libs.config import ConfigManager
from MQSpecFuzz import MQSpecFuzzer, config


PARAMETER_JSON = ROOT / "parameter_constraint.json"
SEQUENCE_JSON = ROOT / "sequence_constraint.json"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def validate_json_schema() -> None:
    parameter_data = json.loads(PARAMETER_JSON.read_text())
    sequence_data = json.loads(SEQUENCE_JSON.read_text())

    for i, item in enumerate(parameter_data):
        _require("Parameter" in item and isinstance(item["Parameter"], list),
                 f"parameter[{i}] missing Parameter list")
        for j, spec in enumerate(item["Parameter"]):
            for block in ["Pre-Condition", "Specification"]:
                _require(block in spec and isinstance(spec[block], list),
                         f"parameter[{i}].Parameter[{j}] missing {block} list")
                for k, constraint in enumerate(spec[block]):
                    for key in ["PacketName", "ParameterName", "Property", "Constraint"]:
                        _require(key in constraint,
                                 f"parameter[{i}].Parameter[{j}].{block}[{k}] missing {key}")

    for i, item in enumerate(sequence_data):
        _require("Sequence" in item and isinstance(item["Sequence"], list),
                 f"sequence[{i}] missing Sequence list")
        for j, step in enumerate(item["Sequence"]):
            _require("Object" in step, f"sequence[{i}].Sequence[{j}] missing Object")
            _require("Action" in step, f"sequence[{i}].Sequence[{j}] missing Action")
            if step["Action"] == "SendingPacket":
                _require("PacketInfo" in step and isinstance(step["PacketInfo"], dict),
                         f"sequence[{i}].Sequence[{j}] missing PacketInfo")
                for key in ["PacketName", "ParameterName", "Property", "Constraint"]:
                    _require(key in step["PacketInfo"],
                             f"sequence[{i}].Sequence[{j}].PacketInfo missing {key}")

    print(f"json schema ok: parameter={len(parameter_data)}, sequence={len(sequence_data)}")


def validate_icm_traversal(rounds: int = 1000) -> None:
    model = MQTT_Interprocedual()
    model.build_interprocedual_model(str(SEQUENCE_JSON))
    for seed in range(rounds):
        random.seed(seed)
        sequence = model.generate_mqtt_sequence()
        _require(sequence, f"empty raw sequence at seed {seed}")
    print(f"raw ICM traversal ok: {rounds} seeds")


def validate_matching(rounds: int = 1000) -> None:
    fuzzer = MQSpecFuzzer(start_broker=False)
    for seed in range(rounds):
        random.seed(seed)
        matched = fuzzer.match_pkt_and_response(fuzzer.generate_interaction_sequence())
        _require(matched, f"empty matched sequence at seed {seed}")
        first_packet_name = None
        for phase in matched:
            for _qos, pairs in phase.items():
                for pkt_constraint, response_constraint in pairs:
                    if first_packet_name is None:
                        pkt_info = pkt_constraint["PacketInfo"]
                        first_packet_name = pkt_info if isinstance(pkt_info, str) else pkt_info["PacketName"]
                    _require(pkt_constraint.get("Object") == "CLIENT",
                             f"non-client request at seed {seed}: {pkt_constraint}")
                    if response_constraint is not None:
                        _require(response_constraint.get("Object") == "SERVER",
                                 f"non-server response at seed {seed}: {response_constraint}")
        _require(first_packet_name == "CONNECT",
                 f"first client packet is not CONNECT at seed {seed}: {first_packet_name}")
    print(f"MQSpecFuzz matching ok: {rounds} seeds")


def validate_packet_instantiation(rounds: int = 1000) -> None:
    # Keep this deterministic and focused on ICM/constraint plumbing rather
    # than random parameter mutation.
    config["mutation-settings"]["parameter_mutation_rate"] = 0
    config["mutation-settings"]["sequence_mutation_rate"] = 0

    fuzzer = MQSpecFuzzer(start_broker=False)
    fuzzer.Socket_Var["ClientId"] = fuzzer.generate_mqtt_id("ClientId")

    for seed in range(rounds):
        random.seed(seed)
        fuzzer.terminal_fuzzing_flag = False
        fuzzer.Phase_State_Var["Pkt_Parameter_Dict"] = {}
        matched = fuzzer.match_pkt_and_response(fuzzer.generate_interaction_sequence())
        for phase in matched:
            qos = next(iter(phase.keys()))
            fuzzer.set_phase_state_var(qos)
            for pkt_constraint, response_constraint in phase[qos]:
                packet_hex = fuzzer.gain_packet(pkt_constraint, response_constraint)
                _require(isinstance(packet_hex, str) and packet_hex,
                         f"empty packet at seed {seed}: {pkt_constraint}")

    for packet_name in ["CONNECT", "PUBLISH", "PUBREL", "SUBSCRIBE", "UNSUBSCRIBE", "DISCONNECT", "AUTH"]:
        packet_hex = fuzzer.gain_packet({"PacketName": packet_name}, generate_mode=True)
        _require(isinstance(packet_hex, str) and packet_hex,
                 f"empty generated packet for {packet_name}")

    print(f"packet instantiation ok: {rounds} seeds + required packet types")


def validate_constraint_application() -> None:
    cfg = ConfigManager().get_config()
    templates = json.loads((ROOT / cfg["mqtt_template_file"]).read_text())

    parameter_operator = Parameter_Operator(cfg)
    field_count = 0
    for packet_name, constraints in parameter_operator.parameter_constraint.items():
        base = copy.deepcopy(templates.get(packet_name, {}))
        if packet_name in ["PUBLISH", "SUBSCRIBE", "UNSUBSCRIBE", "PUBREL"]:
            base.setdefault("Qos", 1)
            base.setdefault("Packet_Identifier", ["00", "01"])
        for constraint in constraints:
            for block in ["Pre-Condition", "Specification"]:
                for spec in constraint.get(block, []):
                    data = copy.deepcopy(base)
                    parameter_operator.replace_compliance_data_to_templeate(spec, data)
                    parameter_operator.mutate_data_to_template(spec, data)
                    field_count += 1

    phase_var = {
        "Qos": 1,
        "Packet_Identifier": ["00", "01"],
        "Pkt_Parameter_Dict": {
            "CONNECT": copy.deepcopy(templates["CONNECT"]),
            "CONNACK": {
                "Topic_Alias_Maximum": 1,
                "Maximum_Qos": 1,
                "Maximum_Packet_Size": 65535,
                "Packet_Identifier": ["00", "01"],
                "ReturnCode": 0,
            },
            "PUBLISH": {**copy.deepcopy(templates["PUBLISH"]), "Packet_Identifier": ["00", "01"], "Qos": 1},
            "PUBREL": {**copy.deepcopy(templates["PUBREL"]), "Packet_Identifier": ["00", "01"]},
            "PUBREC": {"Packet_Identifier": ["00", "01"], "Reason_Code": 0},
            "PUBCOMP": {"Packet_Identifier": ["00", "01"], "Reason_Code": 0},
            "SUBSCRIBE": {**copy.deepcopy(templates["SUBSCRIBE"]), "Packet_Identifier": ["00", "01"]},
            "UNSUBSCRIBE": {**copy.deepcopy(templates["UNSUBSCRIBE"]), "Packet_Identifier": ["00", "01"]},
        },
    }
    sequence_operator = Sequence_Operator(phase_var)
    sequence_count = 0
    sequence_data = json.loads(SEQUENCE_JSON.read_text())
    for item in sequence_data:
        for step in item["Sequence"]:
            packet_info = step.get("PacketInfo")
            if not isinstance(packet_info, dict):
                continue
            packet_name = packet_info["PacketName"]
            data = copy.deepcopy(templates.get(packet_name, {}))
            if packet_name in ["PUBLISH", "SUBSCRIBE", "UNSUBSCRIBE", "PUBREL"]:
                data.setdefault("Packet_Identifier", ["00", "01"])
            sequence_operator.replace_compliance_data_to_templeate({"PacketInfo": packet_info}, data)
            sequence_operator.mutate_data_to_template({"PacketInfo": packet_info}, data)
            sequence_count += 1

    print(f"constraint application ok: field={field_count}, sequence={sequence_count}")


def main() -> None:
    validate_json_schema()
    validate_icm_traversal()
    validate_matching()
    validate_packet_instantiation()
    validate_constraint_application()
    print("offline validation passed")


if __name__ == "__main__":
    main()
