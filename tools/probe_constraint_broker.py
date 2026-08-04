#!/usr/bin/env python3
"""Send one model-derived boundary case to an already running broker."""

from __future__ import annotations

import argparse
import copy
import json
import os
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from libs.Mutation_Operator import Parameter_Operator
from libs.config import ConfigManager
from MQSpecFuzz import MQSpecFuzzer
from mqtt_coder.connect import Connect
from mqtt_coder.subscribe import Subscribe


def build_packets(boundary_offset=128):
    cfg = ConfigManager().get_config()
    templates = json.loads((ROOT / cfg["mqtt_template_file"]).read_text())
    operator = Parameter_Operator(cfg)
    fuzzer = MQSpecFuzzer(start_broker=False)
    fuzzer.Socket_Var["MQTT_Version"] = 5
    fuzzer.Socket_Var["ClientId"] = "constraint-probe"
    fuzzer.set_phase_state_var(0)

    connect_data = copy.deepcopy(templates["CONNECT"])
    connect_data.update({
        "UsernameFlag": 1,
        "PasswordFlag": 1,
        "WillretainFlag": 0,
        "WillFlag": 0,
        "CleanStart": 1,
        "Reserved": 0,
        "Willqos": 0,
        "ClientId": "constraint-probe",
        "Username": cfg["sut-info"].get("user", "test1"),
        "Password": cfg["sut-info"].get("password", "testpassword"),
        "Property": {},
        "WillProperty": {},
    })
    connect_data = fuzzer.sanitize_packet_parameters("CONNECT", connect_data)
    connect_packet = bytes.fromhex(
        Connect("state_fuzz", connect_data, protocol_version=5).toString())

    rule = next(
        item for item in operator.parameter_constraint["SUBSCRIBE"]
        if any(spec.get("ParameterName") == "Topic"
               and spec.get("Property") == "Length"
               and spec.get("Constraint") == ["<=", 65535]
               for spec in item["Specification"])
    )
    specification = next(
        spec for spec in rule["Specification"]
        if spec.get("ParameterName") == "Topic"
        and spec.get("Property") == "Length"
        and spec.get("Constraint") == ["<=", 65535]
    )
    subscribe_data = copy.deepcopy(templates["SUBSCRIBE"])
    subscribe_data.update({
        "Topic": "seed/topic",
        "Qos": 0,
        "TopicNums": 1,
        "NoLocal": 0,
        "RetainAsPublished": 0,
        "RetainHandling": 0,
        "Packet_Identifier": ["00", "01"],
        "Subscription_Identifier": 1,
        "Property": {},
    })
    if boundary_offset < 0 or boundary_offset > 65534:
        raise ValueError("boundary_offset must be between 0 and 65534")
    maximum = specification["Constraint"][1]
    pattern = operator._structural_pattern_for(
        "SUBSCRIBE", "Topic", subscribe_data["Topic"])
    subscribe_data["Topic"] = operator._string_with_length(
        maximum - boundary_offset, pattern)
    context = {
        "kind": "model_boundary_probe",
        "packet": "SUBSCRIBE",
        "constraint": copy.deepcopy(specification),
        "boundary_offset": boundary_offset,
        "value": subscribe_data["Topic"],
    }
    subscribe_data = fuzzer.sanitize_packet_parameters(
        "SUBSCRIBE", subscribe_data, mutation_context=context)
    subscribe_packet = bytes.fromhex(
        Subscribe("state_fuzz", subscribe_data, protocol_version=5).toString())
    return connect_packet, subscribe_packet, subscribe_data, context


def read_varint(packet, offset):
    value = 0
    multiplier = 1
    for index in range(4):
        encoded = packet[offset + index]
        value += (encoded & 0x7f) * multiplier
        if not encoded & 0x80:
            return value, index + 1
        multiplier *= 128
    raise ValueError("malformed MQTT variable byte integer")


def inspect_subscribe_wire(packet):
    _, remaining_bytes = read_varint(packet, 1)
    property_length_offset = 1 + remaining_bytes + 2
    property_length, property_length_bytes = read_varint(
        packet, property_length_offset)
    property_offset = property_length_offset + property_length_bytes
    topic_length_offset = property_offset + property_length
    topic_length = int.from_bytes(
        packet[topic_length_offset:topic_length_offset + 2], "big")
    return {
        "property_length": property_length,
        "property_hex": packet[property_offset:property_offset + property_length].hex(),
        "declared_topic_length": topic_length,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--boundary-offset", type=int, default=128)
    parser.add_argument("--settle", type=float, default=0.05)
    args = parser.parse_args()

    connect_packet, subscribe_packet, data, context = build_packets(args.boundary_offset)
    wire = inspect_subscribe_wire(subscribe_packet)
    result = {
        "constraint": context["constraint"],
        "classification": "compliant_topic_boundary_with_legal_property",
        "properties": sorted(data["Property"]),
        "property_length": wire["property_length"],
        "property_hex": wire["property_hex"],
        "topic_length": len(data["Topic"]),
        "slash_count": data["Topic"].count("/"),
        "subscribe_wire_length": len(subscribe_packet),
        "declared_topic_length": wire["declared_topic_length"],
        "boundary_offset": args.boundary_offset,
    }
    with socket.create_connection((args.host, args.port), timeout=args.timeout) as sock:
        sock.settimeout(args.timeout)
        sock.sendall(connect_packet)
        try:
            result["connect_response"] = sock.recv(4096).hex()
        except socket.timeout:
            result["connect_response"] = ""
        sock.sendall(subscribe_packet)
        time.sleep(args.settle)
        try:
            result["subscribe_response"] = sock.recv(4096).hex()
        except (socket.timeout, ConnectionError) as exc:
            result["subscribe_response"] = ""
            result["socket_result"] = type(exc).__name__

    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
