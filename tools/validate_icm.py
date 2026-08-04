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
from libs.Mutation_Operator import (
    ConstraintStateUnavailable, Mutation_Space, Parameter_Operator, Sequence_Operator,
)
from libs.config import ConfigManager
from MQSpecFuzz import MQSpecFuzzer, config
from mqtt_decoder.mqtt_decoder import MQTT_Decoder
from mqtt_coder.packet import Packet
from mqtt_coder import auth, connect, disconnect, publish, pubrel, subscribe, unsubscribe


PARAMETER_JSON = ROOT / "parameter_constraint.json"
SEQUENCE_JSON = ROOT / "sequence_constraint.json"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _audit_phase_var():
    return {
        "Qos": 1,
        "Packet_Identifier": ["00", "01"],
        "Pkt_Parameter_Dict": {
            "PUBLISH": {"Packet_Identifier": ["00", "01"], "Qos": 1},
        },
        "Packet_History": {
            "PUBLISH": [{"Packet_Identifier": ["00", "01"], "Qos": 1}],
        },
        "In_Flight_Packet_Identifiers": {1},
        "Assigned_Client_Identifiers": set(),
    }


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
                for k, additional in enumerate(
                        step["PacketInfo"].get("AdditionalConstraints", [])):
                    for key in ["PacketName", "ParameterName", "Property", "Constraint"]:
                        _require(key in additional,
                                 f"sequence[{i}].Sequence[{j}].AdditionalConstraints[{k}] missing {key}")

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

    parameter_operator = Parameter_Operator(cfg, _audit_phase_var())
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
                    parameter_operator.mutate_data_to_template(
                        spec, data, packet_name=packet_name)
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


def _constraint_holds(operator, specification, data, relation_value=None) -> bool:
    parameter = specification["ParameterName"]
    property_name = specification["Property"]
    raw_constraint = specification["Constraint"]
    if hasattr(operator, "constraint_parameter_value"):
        value, present = operator.constraint_parameter_value(data, parameter)
    else:
        value = data.get(parameter)
        present = parameter in data and value is not None
    if property_name == "Status" and raw_constraint == "Unacknowledged" and relation_value is not None:
        return value == relation_value
    if property_name in {"Value", "Length", "Order"}:
        constraint_operator, expected = raw_constraint
    elif property_name in {"Relation", "Length-Relation"}:
        constraint_operator = raw_constraint[0]
        expected = relation_value
    else:
        constraint_operator = None
        expected = raw_constraint
    return operator.constraint_holds(
        value, property_name, constraint_operator, expected, present=present)


def validate_constraint_semantics() -> None:
    """Prove both directions for every field-level constraint in the ICM."""
    cfg = ConfigManager().get_config()
    templates = json.loads((ROOT / cfg["mqtt_template_file"]).read_text())
    parameter_operator = Parameter_Operator(cfg, _audit_phase_var())

    for packet_name in ["PUBLISH", "SUBSCRIBE", "UNSUBSCRIBE"]:
        registered = [
            spec
            for rule in parameter_operator.parameter_constraint[packet_name]
            for spec in rule["Specification"]
        ]
        _require(any(
            spec["ParameterName"] == "Topic"
            and spec["Property"] == "Length"
            and spec["Constraint"] == ["<=", 65535]
            for spec in registered
        ), f"{packet_name} Topic <= 65535 was not registered")

    parameter_count = 0
    for packet_name, rules in parameter_operator.parameter_constraint.items():
        base = copy.deepcopy(templates.get(packet_name, {}))
        for rule in rules:
            for specification in rule["Specification"]:
                if specification["ParameterName"] == "ALL":
                    compliant = copy.deepcopy(base)
                    parameter_operator.replace_compliance_data_to_templeate(
                        specification, compliant)
                    _require(all(
                        parameter_operator.constraint_holds(
                            value, "Encoding", constraint_value=specification["Constraint"])
                        for value in compliant.values() if isinstance(value, str)
                    ), f"whole-packet encoding compliance failed: {packet_name}")
                    violating = copy.deepcopy(base)
                    parameter_operator.mutate_from_constraint(
                        packet_name, violating, constraint=rule,
                        specification=specification)
                    _require(any(
                        not parameter_operator.constraint_holds(
                            value, "Encoding", constraint_value=specification["Constraint"])
                        for value in violating.values() if isinstance(value, str)
                    ), f"whole-packet encoding violation failed: {packet_name}")
                    parameter_count += 1
                    continue
                relation_value = None
                if specification["Property"] in {"Relation", "Length-Relation"}:
                    relation_name = specification["Constraint"][1][1]
                    relation_value = 65535 if relation_name == "Maximum_Packet_Size" else 1

                compliant = copy.deepcopy(base)
                parameter_operator.replace_compliance_data_to_templeate(specification, compliant)
                _require(_constraint_holds(
                    parameter_operator, specification, compliant, relation_value),
                    f"compliant generator missed {packet_name}: {specification} -> {compliant.get(specification['ParameterName'])!r}")

                violating = copy.deepcopy(base)
                for precondition in rule.get("Pre-Condition", []):
                    parameter_operator.replace_compliance_data_to_templeate(precondition, violating)
                    _require(_constraint_holds(parameter_operator, precondition, violating),
                             f"precondition generator missed {packet_name}: {precondition}")
                parameter_operator.mutate_from_constraint(
                    packet_name, violating, constraint=rule,
                    specification=specification)
                _require(not _constraint_holds(
                    parameter_operator, specification, violating, relation_value),
                    f"violation generator still satisfies {packet_name}: {specification} -> {violating.get(specification['ParameterName'])!r}")
                parameter_count += 1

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
            },
            "PUBLISH": {"Packet_Identifier": ["00", "01"]},
            "PUBREL": {"Packet_Identifier": ["00", "01"]},
            "PUBREC": {"Packet_Identifier": ["00", "01"]},
            "PUBCOMP": {"Packet_Identifier": ["00", "01"]},
            "SUBSCRIBE": {"Packet_Identifier": ["00", "01"]},
            "UNSUBSCRIBE": {"Packet_Identifier": ["00", "01"]},
        },
    }
    sequence_operator = Sequence_Operator(phase_var)
    sequence_count = 0
    for item in json.loads(SEQUENCE_JSON.read_text()):
        for step in item["Sequence"]:
            specification = step.get("PacketInfo")
            if not isinstance(specification, dict):
                continue
            parameter = specification["ParameterName"]
            if parameter == "ALL":
                data = {}
                sequence_operator.replace_compliance_data_to_templeate(
                    {"PacketInfo": specification}, data)
                _require(data.get("__packet_status_constraint__") == specification["Constraint"],
                         f"whole-packet constraint was not materialized: {specification}")
                sequence_count += 1
                continue

            base = copy.deepcopy(templates.get(specification["PacketName"], {}))
            relation_value = None
            if specification["Property"] in {"Relation", "Length-Relation"}:
                _, relation_value, _, _ = sequence_operator.gain_constraint_var(
                    {"PacketInfo": specification})
            elif specification["Property"] == "Status" and \
                    specification["Constraint"] == "Unacknowledged":
                relation_value = phase_var["Packet_Identifier"]

            compliant = copy.deepcopy(base)
            sequence_operator.replace_compliance_data_to_templeate(
                {"PacketInfo": specification}, compliant)
            _require(_constraint_holds(
                sequence_operator, specification, compliant, relation_value),
                f"sequence generator missed {specification} -> {compliant.get(parameter)!r}")

            violating = copy.deepcopy(base)
            sequence_operator.mutate_data_to_template(
                {"PacketInfo": specification}, violating)
            _require(not _constraint_holds(
                sequence_operator, specification, violating, relation_value),
                f"sequence violation still satisfies {specification} -> {violating.get(parameter)!r}")
            sequence_count += 1

    packet = Packet()
    _require(parameter_operator.constraint_holds(
        ["00", "01"], "Value", ">", 0),
        "encoded non-zero Packet Identifier was not normalized numerically")
    _require(not parameter_operator.constraint_holds(
        ["00", "00"], "Value", ">", 0),
        "encoded zero Packet Identifier unexpectedly satisfies > 0")
    overlong = "mqspec/topic" * 5462
    encoded = packet.toEncodedString(None, len(overlong), overlong)
    _require(len(overlong) > 65535, "overlong encoder fixture is not over the MQTT limit")
    _require(encoded[0] == "ffff", f"overlong declared length is not byte-aligned: {encoded[0]}")
    _require(len(encoded[1]) == len(overlong), "overlong encoder dropped payload bytes")

    print(f"constraint semantics ok: parameter={parameter_count}, sequence={sequence_count}, encoder=overlong")


def validate_sanitized_constraint_violations() -> None:
    """Ensure MQSpecFuzzer normalization does not erase intentional violations."""
    cfg = ConfigManager().get_config()
    templates = json.loads((ROOT / cfg["mqtt_template_file"]).read_text())
    operator = Parameter_Operator(cfg, _audit_phase_var())
    fuzzer = MQSpecFuzzer(start_broker=False)
    fuzzer.Socket_Var["ClientId"] = "constraint-audit"
    fuzzer.set_phase_state_var(1)

    client_packets = {
        "CONNECT", "PUBLISH", "PUBREL", "SUBSCRIBE",
        "UNSUBSCRIBE", "DISCONNECT", "AUTH",
    }

    def sanitized_value(data, parameter):
        context = data.get("__constraint_mutation__", {})
        selected = context.get("constraint", {}) if isinstance(context, dict) else {}
        if parameter in operator.COLLECTION_ALIASES and \
                selected.get("ParameterName") == parameter and \
                selected.get("Property") == "Status":
            return None, False
        value, present = operator.constraint_parameter_value(data, parameter)
        if present or parameter in operator.COLLECTION_ALIASES:
            return value, present
        if parameter in data:
            return data[parameter], data[parameter] is not None
        for container in ["Property", "WillProperty"]:
            values = data.get(container, {})
            if isinstance(values, dict) and parameter in values:
                return values[parameter], values[parameter] is not None
        return None, False

    def encode_client_packet(packet_name, data):
        version = fuzzer.Socket_Var["MQTT_Version"]
        encoders = {
            "CONNECT": lambda: connect.Connect("state_fuzz", data, protocol_version=version),
            "PUBLISH": lambda: publish.Publish("state_fuzz", data, protocol_version=version),
            "PUBREL": lambda: pubrel.Pubrel("state_fuzz", data, protocol_version=version),
            "SUBSCRIBE": lambda: subscribe.Subscribe("state_fuzz", data, protocol_version=version),
            "UNSUBSCRIBE": lambda: unsubscribe.Unsubscribe("state_fuzz", data, protocol_version=version),
            "DISCONNECT": lambda: disconnect.Disconnect("state_fuzz", data, protocol_version=version),
            "AUTH": lambda: auth.Auth("state_fuzz", data, protocol_version=version),
        }
        return encoders[packet_name]().toString()

    checked = 0
    for packet_name in client_packets:
        base = copy.deepcopy(templates.get(packet_name, {}))
        for rule in operator.parameter_constraint[packet_name]:
            for specification in rule["Specification"]:
                if specification["ParameterName"] == "ALL":
                    continue
                mutated = copy.deepcopy(base)
                context = operator.mutate_from_constraint(
                    packet_name, mutated, constraint=rule,
                    specification=specification)
                sanitized = fuzzer.sanitize_packet_parameters(
                    packet_name, mutated, mutation_context=context)
                parameter = specification["ParameterName"]
                value, present = sanitized_value(sanitized, parameter)
                check_data = {parameter: value} if present else {}
                relation_value = None
                if specification["Property"] in {"Relation", "Length-Relation"}:
                    relation_name = specification["Constraint"][1][1]
                    relation_value = 65535 if relation_name == "Maximum_Packet_Size" else 1
                _require(not _constraint_holds(
                    operator, specification, check_data, relation_value),
                    f"sanitizer erased violation {packet_name}: {specification} -> {value!r}")
                packet_hex = encode_client_packet(packet_name, sanitized)
                packet_hex = fuzzer.apply_constraint_wire_values(
                    packet_hex, packet_name, sanitized)
                _require(packet_hex and len(packet_hex) % 2 == 0,
                         f"wire encoding failed {packet_name}: {specification}")
                if parameter == "Properties":
                    _require(isinstance(sanitized.get("Property"), dict)
                             and sanitized["Property"],
                             f"Properties violation did not reach encoder input: {packet_name}")
                    if specification["Property"] == "Length-Relation":
                        _require(operator._constraint_length(sanitized["Property"])
                                 >= relation_value,
                                 f"property length relation was sanitized: {packet_name}")
                        _require(len(packet_hex) // 2 >= relation_value,
                                 f"property length relation did not reach wire: {packet_name}")
                if parameter == "WillProperties":
                    baseline = copy.deepcopy(sanitized)
                    baseline.pop("__constraint_mutation__", None)
                    baseline_hex = encode_client_packet(packet_name, baseline)
                    _require(len(packet_hex) < len(baseline_hex),
                             "WillProperties status violation did not omit its wire field")
                checked += 1

    property_rule = next(
        rule for rule in operator.parameter_constraint["SUBSCRIBE"]
        if any(spec["ParameterName"] == "Property_Length"
               for spec in rule["Specification"])
    )
    property_spec = next(
        spec for spec in property_rule["Specification"]
        if spec["ParameterName"] == "Property_Length"
    )
    property_data = copy.deepcopy(templates["SUBSCRIBE"])
    property_data.update({
        "Topic": "audit/topic", "Qos": 0, "TopicNums": 1,
        "NoLocal": 0, "RetainAsPublished": 0, "RetainHandling": 0,
        "Packet_Identifier": ["00", "01"], "Property": {},
    })
    property_context = operator.mutate_from_constraint(
        "SUBSCRIBE", property_data, constraint=property_rule,
        specification=property_spec)
    property_data = fuzzer.sanitize_packet_parameters(
        "SUBSCRIBE", property_data, mutation_context=property_context)
    _require("Properties" not in property_data,
             "modeled Properties alias leaked into the encoder input")
    _require(property_data["Property"] == {},
             "Property Length precondition did not keep the collection empty")
    _require(property_data["Property_Length"] != 0,
             "Property Length violation did not change the declared value")
    property_hex = subscribe.Subscribe(
        "state_fuzz", property_data,
        protocol_version=fuzzer.Socket_Var["MQTT_Version"]).toString()
    _, remaining_length_bytes = fuzzer._read_mqtt_varint(property_hex, 1)
    property_length_offset = 1 + remaining_length_bytes + 2
    property_wire_length, property_length_bytes = fuzzer._read_mqtt_varint(
        property_hex, property_length_offset)
    _require(property_wire_length == property_data["Property_Length"] > 0,
             "declared Property Length violation did not reach the wire")
    _require(property_length_bytes == 1,
             "small Property Length mismatch used an unexpected varint width")

    topic_rule = next(
        rule for rule in operator.parameter_constraint["SUBSCRIBE"]
        if any(spec["ParameterName"] == "Topic" and spec["Property"] == "Length"
               and spec["Constraint"] == ["<=", 65535]
               for spec in rule["Specification"])
    )
    topic_spec = next(spec for spec in topic_rule["Specification"]
                      if spec["ParameterName"] == "Topic")
    subscribe_data = copy.deepcopy(templates["SUBSCRIBE"])
    subscribe_data.update({
        "Topic": "audit/topic", "Qos": 0, "TopicNums": 1,
        "NoLocal": 0, "RetainAsPublished": 0, "RetainHandling": 0,
        "Packet_Identifier": ["00", "01"], "Property": {},
    })
    context = operator.mutate_from_constraint(
        "SUBSCRIBE", subscribe_data, constraint=topic_rule,
        specification=topic_spec, boundary_offset=128)
    subscribe_data = fuzzer.sanitize_packet_parameters(
        "SUBSCRIBE", subscribe_data, mutation_context=context)
    _require(len(subscribe_data["Topic"]) == 65536,
             "SUBSCRIBE boundary violation was truncated before encoding")
    _require(subscribe_data["Topic"].count("/") == 65536,
             "SUBSCRIBE structural separators were not derived from related constraints")
    from mqtt_coder.subscribe import Subscribe
    subscribe_hex = Subscribe(
        "state_fuzz", subscribe_data,
        protocol_version=fuzzer.Socket_Var["MQTT_Version"]).toString()
    _require("ff7f" in subscribe_hex[:32],
             "SUBSCRIBE overlong topic did not retain a two-byte boundary length")
    _require(len(subscribe_hex) // 2 > 65536,
             "SUBSCRIBE overlong payload did not reach the wire packet")

    structural_rule = next(
        rule for rule in operator.parameter_constraint["SUBSCRIBE"]
        if any(spec.get("Constraint") == ["multi_wildcard_valid", "#"]
               for spec in rule["Specification"])
    )
    structural_spec = next(
        spec for spec in structural_rule["Specification"]
        if spec.get("Constraint") == ["multi_wildcard_valid", "#"]
    )
    structural_data = copy.deepcopy(subscribe_data)
    structural_data["Topic"] = "seed/topic"
    context = operator.mutate_from_constraint(
        "SUBSCRIBE", structural_data, constraint=structural_rule,
        specification=structural_spec, boundary_offset=128)
    structural_data = fuzzer.sanitize_packet_parameters(
        "SUBSCRIBE", structural_data, mutation_context=context)
    _require(len(structural_data["Topic"]) == 65535 - 128,
             "structural violation did not explore the modeled upper-bound neighborhood")
    _require(structural_data["Topic"].count("/") >= len(structural_data["Topic"]) - 1,
             "structural violation did not preserve deep topic levels")
    _require(not operator.constraint_holds(
        structural_data["Topic"], "Value", "multi_wildcard_valid", "#"),
        "expanded structural value no longer violates wildcard placement")

    print(
        "sanitized violations ok: "
        f"constraints={checked}, property_wire={property_wire_length}, "
        f"companion={len(property_data['Topic'])}, overflow=65536, "
        f"structural={len(structural_data['Topic'])}, "
        f"slashes={structural_data['Topic'].count('/')}"
    )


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


def validate_corrected_semantics() -> None:
    cfg = ConfigManager().get_config()
    templates = json.loads((ROOT / cfg["mqtt_template_file"]).read_text())
    phase_var = {
        "Qos": 1,
        "Packet_Identifier": ["00", "07"],
        "Pkt_Parameter_Dict": {
            "CONNACK": {"Maximum_Packet_Size": 64},
            "UNSUBSCRIBE": {"TopicNums": 3, "Packet_Identifier": ["00", "07"]},
        },
        "Packet_History": {
            "PUBREC": [
                {"Packet_Identifier": ["00", "07"]},
                {"Packet_Identifier": ["00", "08"]},
            ],
        },
        "In_Flight_Packet_Identifiers": {7},
        "Assigned_Client_Identifiers": {"existing-client"},
        "SUT_Capabilities": {"Maximum_Will_Qos": 1},
    }
    operator = Parameter_Operator(cfg, phase_var)

    _require(operator._constraint_length("\u6d4b") == 3,
             "UTF-8 length is still counted as Python characters")
    nul_constraint = ["not contains_any", ["Null"]]
    _require(not operator.constraint_holds(
        "abc\x00def", "Value", nul_constraint[0], nul_constraint[1]),
        "embedded NUL unexpectedly satisfies the Topic Name constraint")

    reason_codes = ["0x00", "0x10", "0x80"]
    allowed = operator.generate_constraint_value("Value", "in", reason_codes)
    rejected = operator.generate_constraint_value(
        "Value", "in", reason_codes, violate=True)
    _require(isinstance(allowed, int) and isinstance(rejected, int),
             "numeric reason-code membership generated a non-numeric value")
    _require(operator.constraint_holds(allowed, "Value", "in", reason_codes)
             and not operator.constraint_holds(rejected, "Value", "in", reason_codes),
             "reason-code membership positive/negative generation is incorrect")

    reused = operator.generate_constraint_value(
        "Status", constraint_value="NEW_UNUSED", violate=True)
    _require(reused == 7 and not operator.constraint_holds(
        reused, "Status", constraint_value="NEW_UNUSED", present=True),
        "NEW_UNUSED did not reuse a non-zero in-flight identifier")

    fuzzer = MQSpecFuzzer(start_broker=False)
    fuzzer.Socket_Var["ClientId"] = "wire-audit"
    fuzzer.set_phase_state_var(1)
    fuzzer.Phase_State_Var["Pkt_Parameter_Dict"]["CONNACK"] = {
        "Maximum_Packet_Size": 64,
    }
    packet_operator = Parameter_Operator(cfg, fuzzer.Phase_State_Var)

    packet_rule = next(
        rule for rule in packet_operator.parameter_constraint["DISCONNECT"]
        if any(spec["ParameterName"] == "Packet_Length"
               for spec in rule["Specification"]))
    packet_spec = next(spec for spec in packet_rule["Specification"]
                       if spec["ParameterName"] == "Packet_Length")
    packet_data = copy.deepcopy(templates["DISCONNECT"])
    packet_context = packet_operator.mutate_from_constraint(
        "DISCONNECT", packet_data, constraint=packet_rule,
        specification=packet_spec)
    packet_data = fuzzer.sanitize_packet_parameters(
        "DISCONNECT", packet_data, mutation_context=packet_context)
    packet_hex = disconnect.Disconnect(
        "state_fuzz", packet_data,
        protocol_version=fuzzer.Socket_Var["MQTT_Version"]).toString()
    _require(len(packet_hex) // 2 > 64,
             "Packet_Length relation did not exceed the negotiated wire limit")

    order_rule = next(
        rule for rule in packet_operator.parameter_constraint["CONNECT"]
        if any(spec["ParameterName"] == "Payload_Order"
               for spec in rule["Specification"]))
    order_spec = order_rule["Specification"][0]
    connect_data = copy.deepcopy(templates["CONNECT"])
    connect_data.update({
        "ClientId": "client-X", "UsernameFlag": 1, "Username": "user-Y",
        "PasswordFlag": 0, "Password": "", "WillFlag": 0,
        "WillretainFlag": 0, "Willqos": 0, "CleanStart": 1,
        "Reserved": 0, "Property": {}, "WillProperty": {},
    })
    order_context = packet_operator.mutate_from_constraint(
        "CONNECT", connect_data, constraint=order_rule,
        specification=order_spec)
    connect_data = fuzzer.sanitize_packet_parameters(
        "CONNECT", connect_data, mutation_context=order_context)
    connect_hex = connect.Connect(
        "state_fuzz", connect_data,
        protocol_version=fuzzer.Socket_Var["MQTT_Version"]).toString()
    fixed_len = fuzzer._mqtt_fixed_header_len_from_hex(connect_hex)
    property_offset = fixed_len + 10
    property_length, property_width = fuzzer._read_mqtt_varint(
        connect_hex, property_offset)
    payload_offset = property_offset + property_width + property_length
    first_length = int(connect_hex[payload_offset * 2:payload_offset * 2 + 4], 16)
    first_value = bytes.fromhex(
        connect_hex[(payload_offset + 2) * 2:(payload_offset + 2 + first_length) * 2]
    ).decode("utf-8")
    _require(first_value == "user-Y",
             f"CONNECT payload Order did not swap present fields: {first_value!r}")

    subscribe_data = copy.deepcopy(templates["SUBSCRIBE"])
    subscribe_data.update({
        "Topic": "audit/topic", "Qos": 1, "TopicNums": 1,
        "NoLocal": 0, "RetainAsPublished": 0, "RetainHandling": 0,
        "Packet_Identifier": ["00", "07"], "Property": {},
        "Subscription_Options_Reserved_Bits": [1, 1],
    })
    subscribe_data = fuzzer.sanitize_packet_parameters("SUBSCRIBE", subscribe_data)
    subscribe_hex = subscribe.Subscribe(
        "state_fuzz", subscribe_data,
        protocol_version=fuzzer.Socket_Var["MQTT_Version"]).toString()
    subscribe_hex = fuzzer.apply_constraint_wire_values(
        subscribe_hex, "SUBSCRIBE", subscribe_data)
    options_offset = fuzzer._first_subscribe_options_offset(subscribe_hex)
    options = int(subscribe_hex[options_offset * 2:options_offset * 2 + 2], 16)
    _require(options & 0xc0 == 0xc0,
             "Subscription Options reserved bits did not reach the wire")

    sequence_data = json.loads(SEQUENCE_JSON.read_text())
    old_parameter_rate = config["mutation-settings"]["parameter_mutation_rate"]
    old_sequence_rate = config["mutation-settings"]["sequence_mutation_rate"]
    config["mutation-settings"]["parameter_mutation_rate"] = 0
    config["mutation-settings"]["sequence_mutation_rate"] = 1
    try:
        retain_info = sequence_data[5]["Sequence"][1]["PacketInfo"]
        retained_hex = fuzzer.gain_packet({
            "Object": "CLIENT", "Mode": "constraint", "Qos": "Any",
            "PacketInfo": copy.deepcopy(retain_info),
        })
        _require(int(retained_hex[:2], 16) & 1 == 1,
                 "production gain_packet did not negate the Retain obligation")

        first_info = next(
            item["Sequence"][0]["PacketInfo"] for item in sequence_data
            if item["RAW"].startswith("After a Network Connection is established"))
        first_hex = fuzzer.gain_packet({
            "Object": "CLIENT", "Mode": "constraint", "Qos": "Any",
            "PacketInfo": copy.deepcopy(first_info),
        })
        _require(int(first_hex[:2], 16) >> 4 != 1,
                 "PacketIndex=0 negation still generated CONNECT")

        reserved_info = next(
            item["Sequence"][0]["PacketInfo"] for item in sequence_data
            if item["RAW"].startswith("The Client or Server MUST validate that reserved bits"))
        malformed_ping = fuzzer.gain_packet(
            {"Object": "CLIENT", "Mode": "constraint", "Qos": "Any",
             "PacketInfo": copy.deepcopy(reserved_info)},
            {"Object": "SERVER", "PacketInfo": {"Action": "CCASP"}},
        )
        _require(int(malformed_ping[:2], 16) & 0x0f != 0,
                 "packet-specific PINGREQ reserved-bit trigger was not patched on wire")

        fuzzer.Phase_State_Var["Pkt_Parameter_Dict"]["PUBREL"] = {
            "Packet_Identifier": ["00", "07"],
        }
        forbidden_publish = fuzzer.sequence_mutator("PUBREL")
        _require(forbidden_publish and int(forbidden_publish[:2], 16) >> 4 == 3,
                 "scoped StopSending violation did not re-send PUBLISH after PUBREL")
        after_disconnect = fuzzer.sequence_mutator("DISCONNECT")
        _require(after_disconnect.startswith("c0"),
                 "StopSending violation was not appended after DISCONNECT")
    finally:
        config["mutation-settings"]["parameter_mutation_rate"] = old_parameter_rate
        config["mutation-settings"]["sequence_mutation_rate"] = old_sequence_rate

    sequence_operator = Sequence_Operator(phase_var)
    first_order = {
        "PacketInfo": {
            "PacketName": "PUBREL", "ParameterName": "Packet_Identifier",
            "Property": "Relation", "Constraint": ["=", ["PUBREC[0]", "Packet_Identifier"]],
        }
    }
    second_order = copy.deepcopy(first_order)
    second_order["PacketInfo"]["Constraint"][1][0] = "PUBREC[1]"
    first_data, second_data = {}, {}
    sequence_operator.replace_compliance_data_to_templeate(first_order, first_data)
    sequence_operator.replace_compliance_data_to_templeate(second_order, second_data)
    _require(first_data["Packet_Identifier"] == ["00", "07"]
             and second_data["Packet_Identifier"] == ["00", "08"],
             "PacketIndex ordering did not preserve two PUBREC identifiers")

    assigned_rule = next(
        item for item in sequence_data
        if item["RAW"].startswith("It MUST then process the CONNECT packet"))
    assigned_connect, assigned_connack = {}, {}
    sequence_operator.replace_compliance_data_to_templeate(
        {"PacketInfo": assigned_rule["Sequence"][0]["PacketInfo"]},
        assigned_connect)
    sequence_operator.replace_compliance_data_to_templeate(
        {"PacketInfo": assigned_rule["Sequence"][1]["PacketInfo"]},
        assigned_connack)
    _require(assigned_connect["ClientId"] == ""
             and assigned_connect["CleanStart"] == 1,
             "zero ClientId assignment preconditions were not composed")
    _require(assigned_connack["Assigned_Client_Identifier"],
             "Assigned Client Identifier oracle allowed an empty identifier")

    session_rule = next(
        item for item in sequence_data
        if item["RAW"].startswith("If the Server accepts a connection with Clean Start"))
    session_connack = {}
    sequence_operator.replace_compliance_data_to_templeate(
        {"PacketInfo": session_rule["Sequence"][1]["PacketInfo"]},
        session_connack)
    _require(session_connack == {"Session_Present": 0, "ReturnCode": 0},
             "successful Clean Start CONNACK oracle is incomplete")

    decoder = MQTT_Decoder(
        "CONNECT", "", "20020000f000", protocol_version=5,
        phase_var=phase_var)
    _require(decoder.packet_types_in_payload() == ["CONNACK", "AUTH"],
             "AUTH prohibition oracle cannot inspect multi-packet responses")

    unsubscribe_ack_rule = next(
        item for item in sequence_data
        if any(step.get("PacketInfo", {}).get("PacketName") == "UNSUBACK"
               and step.get("PacketInfo", {}).get("AdditionalConstraints")
               for step in item["Sequence"]))
    unsubscribe_ack_info = next(
        step["PacketInfo"] for step in unsubscribe_ack_rule["Sequence"]
        if step.get("PacketInfo", {}).get("PacketName") == "UNSUBACK"
        and step["PacketInfo"].get("AdditionalConstraints"))
    unsubscribe_ack = {}
    sequence_operator.replace_compliance_data_to_templeate(
        {"PacketInfo": unsubscribe_ack_info}, unsubscribe_ack)
    _require(len(unsubscribe_ack["Reason_Code"]) == 3 and all(
        code in {0x00, 0x11, 0x80, 0x83, 0x87, 0x8f, 0x91}
        for code in unsubscribe_ack["Reason_Code"]),
        "UNSUBACK did not generate one allowed Reason Code per Topic Filter")

    reserved_rule = next(
        item for item in sequence_data if "PacketSpecificMasks" in item)
    _require(reserved_rule["PacketSpecificMasks"]["PUBREL"] == [0, 0, 1, 0]
             and reserved_rule["PacketSpecificMasks"]["PINGREQ"] == [0, 0, 0, 0],
             "packet-specific fixed-header masks are incomplete")
    size_rule = next(
        item for item in sequence_data
        if item["RAW"].startswith("The Server MUST NOT send this property"))
    omission_candidates = size_rule["Sequence"][1]["PacketInfo"].get(
        "OmissionCandidates", [])
    _require(omission_candidates == ["Reason_String", "User_Property"],
             "CONNACK oversize oracle lost its optional-property omission scope")

    parameter_data = json.loads(PARAMETER_JSON.read_text())
    expected_roles = {
        23: "SERVER_CAPABILITY", 25: "SERVER_ORACLE", 34: "SERVER_ORACLE",
        35: "SERVER_ORACLE", 37: "SERVER_ORACLE", 54: "SERVER_ORACLE",
        56: "SERVER_ORACLE", 57: "SERVER_ORACLE",
    }
    for rule_id, role in expected_roles.items():
        _require(parameter_data[rule_id - 1].get("Role") == role,
                 f"P{rule_id:02d} endpoint role is not explicit")

    empty_state = {
        "Pkt_Parameter_Dict": {}, "Packet_History": {},
        "In_Flight_Packet_Identifiers": set(),
    }
    empty_operator = Parameter_Operator(cfg, empty_state)
    new_unused_rule = next(
        rule for rule in empty_operator.parameter_constraint["PUBLISH"]
        if any(spec.get("Constraint") == "NEW_UNUSED"
               for spec in rule["Specification"]))
    new_unused_spec = next(
        spec for spec in new_unused_rule["Specification"]
        if spec.get("Constraint") == "NEW_UNUSED")
    try:
        empty_operator.mutate_from_constraint(
            "PUBLISH", copy.deepcopy(templates["PUBLISH"]),
            constraint=new_unused_rule, specification=new_unused_spec)
    except ConstraintStateUnavailable:
        pass
    else:
        raise AssertionError("NEW_UNUSED fabricated an in-flight identifier")
    _require(not empty_state["In_Flight_Packet_Identifiers"],
             "failed NEW_UNUSED generation changed protocol history")

    stateful_operator = Parameter_Operator(cfg, _audit_phase_var())
    retransmission_rule = next(
        rule for rule in stateful_operator.parameter_constraint["PUBLISH"]
        if any(pre.get("Constraint") == "RETRANSMISSION"
               for pre in rule.get("Pre-Condition", [])))
    dup_spec = next(spec for spec in retransmission_rule["Specification"]
                    if spec["ParameterName"] == "Dup")
    retransmission_data = copy.deepcopy(templates["PUBLISH"])
    retransmission_data.update({
        "Qos": 1, "Dup": 1, "Topic": "audit/retry", "Msg": "retry",
        "Packet_Identifier": ["00", "09"], "Property": {},
    })
    retransmission_context = stateful_operator.mutate_from_constraint(
        "PUBLISH", retransmission_data, constraint=retransmission_rule,
        specification=dup_spec)
    retransmission_data = fuzzer.sanitize_packet_parameters(
        "PUBLISH", retransmission_data, mutation_context=retransmission_context)
    retransmission_hex = publish.Publish(
        "state_fuzz", retransmission_data,
        protocol_version=fuzzer.Socket_Var["MQTT_Version"]).toString()
    fixed_length = fuzzer._mqtt_fixed_header_len_from_hex(retransmission_hex)
    topic_bytes = retransmission_data["Topic"].encode("utf-8")
    identifier_offset = fixed_length + 2 + len(topic_bytes)
    _require(retransmission_data["Packet_Identifier"] == ["00", "01"]
             and retransmission_data["Dup"] == 0
             and retransmission_hex[identifier_offset * 2:identifier_offset * 2 + 4] == "0001",
             "P26 did not reuse the actual unacknowledged PUBLISH identifier on wire")

    order_rule = next(
        rule for rule in stateful_operator.parameter_constraint["PUBLISH"]
        if any(spec["ParameterName"] == "Variable_Header_Order"
               for spec in rule["Specification"]))
    order_spec = next(spec for spec in order_rule["Specification"]
                      if spec["ParameterName"] == "Variable_Header_Order")
    order_data = copy.deepcopy(templates["PUBLISH"])
    order_data.update({
        "Qos": 1, "Topic": "audit/order", "Msg": "order",
        "Packet_Identifier": ["00", "01"], "Property": {},
    })
    order_context = stateful_operator.mutate_from_constraint(
        "PUBLISH", order_data, constraint=order_rule, specification=order_spec)
    order_data = fuzzer.sanitize_packet_parameters(
        "PUBLISH", order_data, mutation_context=order_context)
    order_hex = publish.Publish(
        "state_fuzz", order_data,
        protocol_version=fuzzer.Socket_Var["MQTT_Version"]).toString()
    order_offset = fuzzer._mqtt_fixed_header_len_from_hex(order_hex)
    _require(order_hex[order_offset * 2:order_offset * 2 + 4] == "0001",
             "P11 variable-header order mutation did not put Packet Identifier before Topic")

    reserved_info = next(
        item["Sequence"][0]["PacketInfo"] for item in sequence_data
        if item["RAW"].startswith("The Client or Server MUST validate that reserved bits"))
    variant_fuzzer = MQSpecFuzzer(start_broker=False)
    variant_fuzzer.Socket_Var["ClientId"] = "variant-audit"
    variant_fuzzer.set_phase_state_var(1)
    old_sequence_rate = config["mutation-settings"]["sequence_mutation_rate"]
    config["mutation-settings"]["sequence_mutation_rate"] = 1
    try:
        for packet_name in reserved_info["PacketVariants"]:
            info = copy.deepcopy(reserved_info)
            info["PacketVariants"] = [packet_name]
            packet_hex = variant_fuzzer.gain_packet({
                "Object": "CLIENT", "Mode": "constraint", "Qos": "Any",
                "PacketInfo": info,
            })
            legal = int("".join(map(str, reserved_info["PacketSpecificMasks"][packet_name])), 2)
            _require(int(packet_hex[:2], 16) & 0x0f != legal,
                     f"S20 {packet_name} reserved-bit variant stayed legal on wire")

        order_sequence = next(
            item for item in sequence_data
            if item["RAW"].startswith("The Client MUST send PUBREL packets in the order"))
        variant_fuzzer.Phase_State_Var["Packet_History"]["PUBREC"] = [
            {"Packet_Identifier": ["00", "07"]},
            {"Packet_Identifier": ["00", "08"]},
        ]
        generated_ids = []
        for step in order_sequence["Sequence"]:
            info = step.get("PacketInfo", {})
            if step.get("Object") != "Client" or info.get("PacketName") != "PUBREL":
                continue
            variant_fuzzer.gain_packet({
                "Object": "CLIENT", "Mode": "constraint", "Qos": 2,
                "PacketInfo": copy.deepcopy(info),
            })
            generated_ids.append(variant_fuzzer.current_seed_template["Packet_Identifier"])
        _require(generated_ids == [["00", "08"], ["00", "07"]],
                 f"S31 production ordering mutation did not reverse PUBREC order: {generated_ids}")
    finally:
        config["mutation-settings"]["sequence_mutation_rate"] = old_sequence_rate

    model = MQTT_Interprocedual()
    model.build_interprocedual_model(str(SEQUENCE_JSON))
    expected_action_count = sum(
        1 for item in sequence_data
        for left, right in zip(item["Sequence"], item["Sequence"][1:])
        if left.get("Action") == "SendingPacket" and right.get("Action") == "CCASP")
    modeled_actions = [
        trigger for phase in [
            model.Auth_Phase.get_phase(), model.Publish_Phase.get_phase(),
            model.Subscribe_Phase.get_phase(), model.Unsubscribe_Phase.get_phase(),
            model.Disconnect_Phase.get_phase(), model.Ping_Phase.get_phase(),
        ]
        for trigger in phase.triggers.values()
        if isinstance(trigger.constraint, dict)
        and trigger.constraint.get("ExpectedAction", {}).get("Action") == "CCASP"
    ]
    _require(len({trigger.constraint_token for trigger in modeled_actions}) == expected_action_count,
             "CCASP actions were lost while constructing the ICM")
    variant_fuzzer.last_network_error = "ExpectedResponseTimeout"
    variant_fuzzer.last_network_closed_after_response = False
    action_constraint = {"PacketInfo": {"Action": "CCASP"}}
    _require(variant_fuzzer.response_satisfies_action(-1, action_constraint) is False,
             "CCASP oracle still treats a timeout as a closed connection")
    variant_fuzzer.last_network_error = "ConnectionClosed"
    _require(variant_fuzzer.response_satisfies_action(-1, action_constraint) is True,
             "CCASP oracle rejected an observed connection close")
    _require(variant_fuzzer.response_satisfies_action(
        0, {"PacketInfo": "CONNACK"}) is None,
        "compliance packet-name response was misclassified as an action oracle")
    variant_fuzzer.last_network_closed_after_response = False
    _require(variant_fuzzer.fatal_server_packet_close_oracle(
        0, "2003008000") is False,
        "fatal CONNACK without a close passed the passive S09 oracle")
    variant_fuzzer.last_network_closed_after_response = True
    _require(variant_fuzzer.fatal_server_packet_close_oracle(
        0, "2003008000") is True,
        "fatal CONNACK followed by close failed the passive S09 oracle")

    duplicate_rule = next(
        item for item in sequence_data if "second CONNECT" in item["RAW"])
    duplicate_info = copy.deepcopy(duplicate_rule["Sequence"][1]["PacketInfo"])
    duplicate_hex = variant_fuzzer.gain_packet({
        "Object": "CLIENT", "Mode": "constraint", "Qos": "Any",
        "PacketInfo": duplicate_info,
    }, {"Object": "SERVER", "PacketInfo": {"Action": "CCASP"}})
    duplicate_decoder = MQTT_Decoder(
        "CONNECT", "", duplicate_hex, protocol_version=5,
        phase_var=variant_fuzzer.Phase_State_Var)
    _require(duplicate_decoder.packet_types_in_payload() == ["CONNECT", "CONNECT"],
             "S12 did not place two CONNECT packets on the same wire send")

    lifecycle_fuzzer = MQSpecFuzzer(start_broker=False)
    lifecycle_fuzzer._track_outbound_packet_identifier(
        "PUBLISH", {"Qos": 2, "Packet_Identifier": ["00", "07"]})
    _require(7 in lifecycle_fuzzer.Phase_State_Var[
        "Unacknowledged_PUBLISH_Identifiers"],
        "QoS2 PUBLISH was not tracked as unacknowledged")
    lifecycle_decoder = MQTT_Decoder(
        "PUBLISH", "", "500400070000", protocol_version=5,
        phase_var=lifecycle_fuzzer.Phase_State_Var)
    lifecycle_decoder.compare_packet_with_constraint({
        "PacketInfo": {
            "PacketName": "PUBREC", "ParameterName": "Packet_Identifier",
            "Property": "Value", "Constraint": ["=", "0x0007"],
        },
    })
    _require(7 not in lifecycle_fuzzer.Phase_State_Var[
        "Unacknowledged_PUBLISH_Identifiers"],
        "PUBREC did not end the QoS2 PUBLISH-unacknowledged lifetime")

    class _SyntheticTrigger:
        def __init__(self, constraint):
            self.constraint = constraint

        def get_trigger_constraint(self):
            return copy.deepcopy(self.constraint)

    new_process_trigger = _SyntheticTrigger({
        "Object": "CLIENT", "Mode": "mutated", "Qos": 2,
        "PacketInfo": {
            "PacketName": "PUBLISH", "ParameterName": "Packet_Identifier",
            "Property": "Relation", "Constraint": ["=", ["PUBCOMP", "Packet_Identifier"]],
            "Action": "NewProcess",
        },
    })
    matched = variant_fuzzer.match_pkt_and_response([{2: [new_process_trigger]}])
    process_response = matched[0][2][0][1]
    _require(process_response["PacketInfo"]["PacketName"] == "PUBREC"
             and process_response["PacketInfo"]["ProcessState"] == "NEW",
             "NewProcess did not become an observable PUBREC oracle")
    variant_fuzzer.Phase_State_Var["Completed_QoS2_Packet_Identifiers"] = {7}
    variant_fuzzer._track_outbound_packet_identifier(
        "PUBLISH", {"Qos": 2, "Packet_Identifier": ["00", "07"]})
    _require(7 in variant_fuzzer.Phase_State_Var["New_Process_Packet_Identifiers"],
             "completed QoS2 identifier was not classified as a new process")
    variant_fuzzer.Phase_State_Var["Pkt_Parameter_Dict"]["PUBLISH"] = {
        "Packet_Identifier": ["00", "07"],
    }
    process_decoder = MQTT_Decoder(
        "PUBLISH", "", "500400070000", protocol_version=5,
        phase_var=variant_fuzzer.Phase_State_Var)
    process_decoder.compare_packet_with_constraint(process_response)
    _require(not process_decoder.compare_error_flag
             and 7 not in variant_fuzzer.Phase_State_Var["New_Process_Packet_Identifiers"],
             "new-process PUBREC oracle was not consumed by the decoder")

    variant_fuzzer.Phase_State_Var["Pkt_Parameter_Dict"]["UNSUBSCRIBE"] = {
        "TopicNums": 1,
    }
    oracle_fixtures = {
        "2003020000": 25,
        "400400010100": 34,
        "500400010100": 35,
        "700400010100": 37,
        "b00400010001": 54,
        "2003018000": 56,
        "2003000100": 57,
    }
    observed_oracles = set()
    for payload, expected_rule in oracle_fixtures.items():
        decoder = MQTT_Decoder(
            "audit", "", payload, protocol_version=5,
            phase_var=variant_fuzzer.Phase_State_Var)
        failures = decoder.compare_server_parameter_oracles(
            variant_fuzzer.server_parameter_oracles)
        _require(any(item["rule"] == expected_rule for item in failures),
                 f"P{expected_rule:02d} server oracle did not reject its wire fixture")
        observed_oracles.update(item["rule"] for item in failures)
    _require(observed_oracles == set(oracle_fixtures.values()),
             f"unexpected server-oracle coverage: {observed_oracles}")
    valid_connack = MQTT_Decoder(
        "CONNECT", "", "2003000000", protocol_version=5,
        phase_var=variant_fuzzer.Phase_State_Var)
    _require(not valid_connack.compare_server_parameter_oracles(
        variant_fuzzer.server_parameter_oracles),
        "valid CONNACK failed a server parameter oracle")

    print("corrected semantic wire/runtime proofs ok")


def validate_sequence_production_coverage() -> None:
    sequence_data = json.loads(SEQUENCE_JSON.read_text())
    expected = [
        (rule_index, step_index, step["PacketInfo"])
        for rule_index, rule in enumerate(sequence_data, 1)
        for step_index, step in enumerate(rule["Sequence"], 1)
        if isinstance(step.get("PacketInfo"), dict)
        and step["PacketInfo"].get("Mutation") == "NEGATE"
    ]
    fuzzer = MQSpecFuzzer(start_broker=False)
    fuzzer.Socket_Var["ClientId"] = "production-coverage"
    fuzzer.set_phase_state_var(2)
    fuzzer.Phase_State_Var.update({
        "Packet_Identifier": ["00", "07"],
        "Pkt_Parameter_Dict": {
            "CONNACK": {
                "Topic_Alias_Maximum": 1, "Maximum_Qos": 1,
                "Maximum_QoS": 1, "Retain_Available": 0,
            },
            "PUBLISH": {"Packet_Identifier": ["00", "07"], "Qos": 2},
            "PUBREC": {"Packet_Identifier": ["00", "07"], "Reason_Code": 0},
            "PUBCOMP": {"Packet_Identifier": ["00", "07"]},
        },
        "Packet_History": {
            "PUBREC": [
                {"Packet_Identifier": ["00", "07"]},
                {"Packet_Identifier": ["00", "08"]},
            ],
        },
        "In_Flight_Packet_Identifiers": {7},
    })
    old_parameter_rate = config["mutation-settings"]["parameter_mutation_rate"]
    old_sequence_rate = config["mutation-settings"]["sequence_mutation_rate"]
    config["mutation-settings"]["parameter_mutation_rate"] = 0
    config["mutation-settings"]["sequence_mutation_rate"] = 1
    covered = []
    try:
        for rule_index, step_index, info in expected:
            packet_hex = fuzzer.gain_packet({
                "Object": "CLIENT", "Mode": "constraint", "Qos": 2,
                "PacketInfo": copy.deepcopy(info),
            })
            parameter = info["ParameterName"]
            data = fuzzer.current_seed_template
            if info.get("PacketIndex") == 0 and info.get("PacketName") == "CONNECT":
                violated = int(packet_hex[:2], 16) >> 4 != 1
            elif parameter == "Retain":
                violated = int(packet_hex[:2], 16) & 1 == 1
            elif parameter == "Topic_Alias":
                alias = data.get("Property", {}).get("Topic_Alias")
                if info["Property"] == "Status":
                    violated = alias is not None
                else:
                    violated = Parameter_Operator._encoded_integer(alias) > 1
            elif parameter == "Qos":
                violated = ((int(packet_hex[:2], 16) >> 1) & 0x03) > 1
            elif parameter == "Packet_Identifier":
                relation_packet = info["Constraint"][1][0]
                if relation_packet == "PUBLISH":
                    violated = data[parameter] != ["00", "07"]
                elif relation_packet == "PUBREC[0]":
                    violated = data[parameter] == ["00", "08"]
                elif relation_packet == "PUBREC[1]":
                    violated = data[parameter] == ["00", "07"]
                else:
                    violated = True
            else:
                violated = False
            _require(violated,
                     f"S{rule_index:02d}.{step_index} NEGATE did not reach production wire")
            covered.append((rule_index, step_index))
    finally:
        config["mutation-settings"]["parameter_mutation_rate"] = old_parameter_rate
        config["mutation-settings"]["sequence_mutation_rate"] = old_sequence_rate
    _require(len(covered) == len(expected), "not every sequence NEGATE clause was executed")
    print(f"sequence production coverage ok: negate={len(covered)}")


def main() -> None:
    validate_json_schema()
    validate_mutation_energy_diagnostics()
    validate_wire_flag_patch()
    validate_icm_traversal()
    validate_matching()
    validate_packet_instantiation()
    validate_constraint_application()
    validate_constraint_semantics()
    validate_sanitized_constraint_violations()
    validate_corrected_semantics()
    validate_sequence_production_coverage()
    print("offline validation passed")


if __name__ == "__main__":
    main()
