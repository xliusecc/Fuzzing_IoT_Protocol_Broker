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
from libs.Mutation_Operator import Mutation_Space, Parameter_Operator, Sequence_Operator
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


def validate_mutation_energy_diagnostics() -> None:
    mutation_space = Mutation_Space()

    for pkt_name, energy in mutation_space.ms_parameters_energy.items():
        values = list(energy.values())
        _require(abs(sum(values) - 1.0) < 1e-9,
                 f"{pkt_name} initial energy does not sum to 1: {energy}")
        _require(max(values) - min(values) < 1e-12,
                 f"{pkt_name} initial energy is not uniform: {energy}")

    # Expected-empty packets (QoS0 PUBLISH / DISCONNECT style behavior) are
    # normal, not no-feedback rewards.  A single normal-only observation has no
    # sensitivity and should not move energy away from uniform.
    mutation_space = Mutation_Space()
    before = dict(mutation_space.ms_parameters_energy["PUBLISH"])
    mutation_space.current_mutate_var = {
        "status": True,
        "packet": "PUBLISH",
        "parameter": "Topic",
        "event": None,
    }
    mutation_space.parse_response(0, "", expect_response=False, reward_no_feedback_empty=False)
    _require(all(abs(before[k] - mutation_space.ms_parameters_energy["PUBLISH"][k]) < 1e-12 for k in before),
             "expected-empty normal feedback unexpectedly changed mutation energy")
    _require(mutation_space.energy_update_stats["PUBLISH"]["Topic"]["skipped_no_feedback"] == 1,
             "expected-empty diagnostic counter was not updated")
    _require(mutation_space.energy_update_stats["PUBLISH"]["Topic"]["normal_feedback"] == 1,
             "expected-empty feedback was not classified as normal")

    # Unexpected empty when a response is expected is abnormal and should give
    # the field positive sensitivity under the robust utility model.
    before = dict(mutation_space.ms_parameters_energy["PUBLISH"])
    mutation_space.current_mutate_var = {
        "status": True,
        "packet": "PUBLISH",
        "parameter": "Topic",
        "event": None,
    }
    mutation_space.parse_response(0, "", expect_response=True)
    _require(mutation_space.ms_parameters_energy["PUBLISH"]["Topic"] > before["Topic"],
             "unexpected empty feedback did not increase Topic robust utility")
    _require(mutation_space.energy_update_stats["PUBLISH"]["Topic"]["abnormal_feedback"] == 1,
             "unexpected empty feedback was not classified as abnormal")

    # A field that is always normal is not automatically rewarded.
    mutation_space = Mutation_Space()
    before = dict(mutation_space.ms_parameters_energy["PUBLISH"])
    for _ in range(50):
        mutation_space.current_mutate_var = {
            "status": True,
            "packet": "PUBLISH",
            "parameter": "Msg",
            "event": None,
        }
        mutation_space.parse_response(0, "40020001", expect_response=True)
    _require(abs(mutation_space.ms_parameters_energy["PUBLISH"]["Msg"] - before["Msg"]) < 1e-12,
             "always-normal payload field was incorrectly rewarded")

    print("mutation energy diagnostics ok")


def validate_wire_flag_patch() -> None:
    fuzzer = MQSpecFuzzer(start_broker=False)

    def mark(packet, parameter, value):
        fuzzer.parameter_mutation_space.current_mutate_var = {
            "status": True,
            "packet": packet,
            "parameter": parameter,
            "event": None,
            "mutated_value": value,
        }

    # CONNECT flags byte is after fixed header + protocol name + protocol level.
    connect_hex = (
        "102e00044d51545405c200000c6162636465666768696a6b6c"
        "00057465737431000c7465737470617373776f7264"
    )
    mark("CONNECT", "UsernameFlag", "abc")
    patched = fuzzer.apply_wire_flag_mutation(connect_hex, "CONNECT")
    _require(patched[18:20] == "61", f"CONNECT flags byte was not patched: {patched}")

    mark("PUBLISH", "Qos", 0x0f)
    patched = fuzzer.apply_wire_flag_mutation("321000016100000061626364", "PUBLISH")
    _require(patched[:2] == "3f", f"PUBLISH fixed-header flags were not patched: {patched}")
    _require(fuzzer.publish_hex_expects_response(patched) is True,
             "PUBLISH QoS bits from patched hex should expect a response")

    mark("UNSUBSCRIBE", "Qos", 0x0f)
    patched = fuzzer.apply_wire_flag_mutation("a20a000100000161", "UNSUBSCRIBE")
    _require(patched[:2] == "af", f"UNSUBSCRIBE fixed-header flags were not patched: {patched}")

    # Generate a real SUBSCRIBE packet so the variable property length and
    # topic-filter length parser are exercised.
    old_pm_rate = config["mutation-settings"]["parameter_mutation_rate"]
    old_seq_rate = config["mutation-settings"]["sequence_mutation_rate"]
    config["mutation-settings"]["parameter_mutation_rate"] = 0
    config["mutation-settings"]["sequence_mutation_rate"] = 0
    try:
        fuzzer.Socket_Var["ClientId"] = fuzzer.generate_mqtt_id("ClientId")
        fuzzer.set_phase_state_var(1)
        subscribe_hex = fuzzer.gain_packet({"Object": "CLIENT", "Mode": "compliance", "Qos": 1, "PacketInfo": "SUBSCRIBE"})
        offset = fuzzer._first_subscribe_options_offset(subscribe_hex)
        _require(offset is not None, f"could not locate SUBSCRIBE options byte: {subscribe_hex}")
        mark("SUBSCRIBE", "NoLocal", 0xc0)
        patched = fuzzer.apply_wire_flag_mutation(subscribe_hex, "SUBSCRIBE")
        _require(patched[offset * 2: offset * 2 + 2] == "c0",
                 f"SUBSCRIBE options byte was not patched at {offset}: {patched}")
    finally:
        config["mutation-settings"]["parameter_mutation_rate"] = old_pm_rate
        config["mutation-settings"]["sequence_mutation_rate"] = old_seq_rate

    print("wire flag patch ok")


def main() -> None:
    validate_json_schema()
    validate_mutation_energy_diagnostics()
    validate_wire_flag_patch()
    validate_icm_traversal()
    validate_matching()
    validate_packet_instantiation()
    validate_constraint_application()
    print("offline validation passed")


if __name__ == "__main__":
    main()
