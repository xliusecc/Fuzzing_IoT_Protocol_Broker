import base64
import copy
import json
import random
import string
from collections import deque

from subprocess import Popen, PIPE, STDOUT
from mqtt_decoder_mqttcodec.mqtt_decoder import decode_mqtt_packet


class Mutation_Space:
    # Robust-sensitivity energy model.  A useful field is neither
    # "always normal" (payload-like, low information) nor "almost always
    # connection-breaking" (flag-like, low continuation value).  The active
    # feedback classes are:
    #   N: normal, including expected-empty packets such as QoS0 PUBLISH
    #   A: abnormal but non-interrupting, e.g. unexpected empty/timeout
    #   I: abnormal connection interruption, including broker DISCONNECT
    DEFAULT_WINDOW_SIZE = 300
    DEFAULT_WARMUP_PER_FIELD = 30
    DEFAULT_EPSILON = 0.05
    DEFAULT_INTERRUPTION_SENSITIVITY = 0.25
    DEFAULT_INTERRUPTION_PENALTY_GAMMA = 4.0

    def __init__(self):
        self.current_mutate_var = {
            "status": False,
            "packet": None,
            "parameter": None,
            "event": None
        }

        # Keep the mutation-space model neutral: no semantic priors, no
        # per-field caps/floors.  Every field of the same packet starts with
        # identical energy, as in the original implementation.  The only extra
        # state below is diagnostic counters used to explain online feedback.
        self.ms_parameters_energy = {
            'PUBLISH': {
                'Msg': 0.0,
                'Topic': 0.0,
                'Qos': 0.0,
                'Retain': 0.0,
                'Dup': 0.0
            },
            'SUBSCRIBE': {
                'Topic': 0.0,
                'Qos': 0.0,
                'TopicNums': 0.0,
                'NoLocal': 0.0,
                'RetainAsPublished': 0.0,
                'RetainHandling': 0.0
            },
            'UNSUBSCRIBE': {
                'Topic': 0.0,
                'Qos': 0.0,
                'TopicNums': 0.0
            },
            'CONNECT': {
                'UsernameFlag': 0.0,
                'PasswordFlag': 0.0,
                'WillretainFlag': 0.0,
                'WillFlag': 0.0,
                'CleanStart': 0.0,
                'Reserved': 0.0,
                'ClientId': 0.0,
                'WillTopic': 0.0,
                'WillPayload': 0.0,
                'Willqos': 0.0
            },
            'PUBREL': {
                'Reason_Code': 0.0,
                'Packet_Identifier': 0.0
            },
            'DISCONNECT': {
                'Reason_Code': 0.0
            }
        }
        self.energy_model_settings = {
            "window_size": self.DEFAULT_WINDOW_SIZE,
            "warmup_per_field": self.DEFAULT_WARMUP_PER_FIELD,
            "epsilon": self.DEFAULT_EPSILON,
            "interruption_sensitivity": self.DEFAULT_INTERRUPTION_SENSITIVITY,
            "interruption_penalty_gamma": self.DEFAULT_INTERRUPTION_PENALTY_GAMMA,
        }
        self.feedback_windows = self._init_feedback_windows()
        self.energy_update_stats = self._init_energy_update_stats()
        self._initialize_uniform_energy()

    def _init_feedback_windows(self):
        window_size = self.energy_model_settings["window_size"]
        return {
            pkt_name: {
                parameter_name: deque(maxlen=window_size)
                for parameter_name in parameters
            }
            for pkt_name, parameters in self.ms_parameters_energy.items()
        }

    def _init_energy_update_stats(self):
        return {
            pkt_name: {
                parameter_name: {
                    "selected": 0,
                    "increased": 0,
                    "decreased": 0,
                    "normal_response": 0,
                    "response_error": 0,
                    "protocol_error_response": 0,
                    "empty_response_rewarded": 0,
                    "skipped_no_feedback": 0,
                    "mutation_error": 0,
                    "wire_patched": 0,
                    "normal_feedback": 0,
                    "abnormal_feedback": 0,
                    "interruption_feedback": 0,
                    "expected_empty_normal": 0,
                    "unexpected_empty": 0,
                    "robust_utility": 0.0,
                }
                for parameter_name in parameters
            }
            for pkt_name, parameters in self.ms_parameters_energy.items()
        }

    def _initialize_uniform_energy(self):
        for pkt_name, parameter_energy_dict in self.ms_parameters_energy.items():
            parameter_num = max(1, len(parameter_energy_dict))
            for parameter_name in parameter_energy_dict.keys():
                parameter_energy_dict[parameter_name] = 1.0 / parameter_num

    def update_mutation_energy(self, pkt_name, parameter_name, event, alpha=0.02, beta=0.01):
        """
        Update mutation energy using the original neutral bandit rule.

        This intentionally has no semantic field prior and no per-field
        type-aware cap/floor.  It keeps only the original generic 0.01/0.99
        clamp to avoid a probability becoming negative or permanently zero.
        """
        if pkt_name not in self.ms_parameters_energy:
            raise ValueError("Invalid packet name: {}".format(pkt_name))
        parameter_energy_dict = self.ms_parameters_energy[pkt_name]

        if parameter_name not in parameter_energy_dict:
            raise ValueError("Invalid parameter name: {}".format(parameter_name))

        if event == "Increasing_Energy":
            parameter_energy_dict[parameter_name] += alpha
            self.energy_update_stats[pkt_name][parameter_name]["increased"] += 1
        elif event == "Decreasing_Energy":
            parameter_energy_dict[parameter_name] -= beta
            self.energy_update_stats[pkt_name][parameter_name]["decreased"] += 1
        else:
            raise ValueError("Invalid event: {}".format(event))

        # Original generic clamp.  This is not semantic; it is only numerical
        # protection for the probability distribution.
        parameter_energy_dict[parameter_name] = max(0.01, min(parameter_energy_dict[parameter_name], 0.99))

        total_energy = sum(parameter_energy_dict.values())
        adjustment_factor = 1.0 - parameter_energy_dict[parameter_name]
        remaining_total_energy = total_energy - parameter_energy_dict[parameter_name]

        if remaining_total_energy <= 0:
            return

        for param in parameter_energy_dict:
            if param != parameter_name:
                parameter_energy_dict[param] *= adjustment_factor / remaining_total_energy
                parameter_energy_dict[param] = max(0.01, min(parameter_energy_dict[param], 0.99))

    def _record_parameter_selected(self, pkt_name, parameter_name):
        try:
            self.energy_update_stats[pkt_name][parameter_name]["selected"] += 1
        except KeyError:
            pass

    def _record_stat(self, pkt_name, parameter_name, stat_name):
        try:
            self.energy_update_stats[pkt_name][parameter_name][stat_name] += 1
        except KeyError:
            pass

    def _set_stat(self, pkt_name, parameter_name, stat_name, value):
        try:
            self.energy_update_stats[pkt_name][parameter_name][stat_name] = value
        except KeyError:
            pass

    def _feedback_counts(self, pkt_name, parameter_name):
        window = self.feedback_windows[pkt_name][parameter_name]
        normal = sum(1 for item in window if item == "N")
        abnormal = sum(1 for item in window if item == "A")
        interruption = sum(1 for item in window if item == "I")
        return normal, abnormal, interruption

    def _robust_utility(self, normal, abnormal, interruption):
        total = normal + abnormal + interruption
        if total <= 0:
            return 0.0
        p_normal = normal / total
        p_abnormal = abnormal / total
        p_interruption = interruption / total
        mu = self.energy_model_settings["interruption_sensitivity"]
        gamma = self.energy_model_settings["interruption_penalty_gamma"]

        sensitivity = p_abnormal + mu * p_interruption
        survivability = p_normal + p_abnormal
        interruption_penalty = max(0.0, 1.0 - p_interruption) ** gamma
        return sensitivity * survivability * interruption_penalty

    def _utility_energy_distribution(self, pkt_name):
        fields = list(self.ms_parameters_energy[pkt_name].keys())
        field_num = max(1, len(fields))
        uniform = {field: 1.0 / field_num for field in fields}
        utilities = {}
        for field in fields:
            normal, abnormal, interruption = self._feedback_counts(pkt_name, field)
            utility = self._robust_utility(normal, abnormal, interruption)
            utilities[field] = utility
            self._set_stat(pkt_name, field, "robust_utility", utility)

        total_utility = sum(utilities.values())
        if total_utility <= 0:
            utility_energy = uniform
        else:
            epsilon = self.energy_model_settings["epsilon"]
            utility_energy = {
                field: epsilon / field_num + (1.0 - epsilon) * utilities[field] / total_utility
                for field in fields
            }

        warmup_per_field = self.energy_model_settings["warmup_per_field"]
        if warmup_per_field <= 0:
            omega = 1.0
        else:
            total_feedback = sum(len(self.feedback_windows[pkt_name][field]) for field in fields)
            omega = min(1.0, total_feedback / (field_num * warmup_per_field))

        return {
            field: (1.0 - omega) * uniform[field] + omega * utility_energy[field]
            for field in fields
        }

    def _recompute_packet_energy(self, pkt_name):
        if pkt_name not in self.ms_parameters_energy:
            return
        new_energy = self._utility_energy_distribution(pkt_name)
        self.ms_parameters_energy[pkt_name].update(new_energy)

    def _record_feedback(self, pkt_name, parameter_name, feedback_class):
        """Record one robust-model feedback event and recompute packet energy.

        feedback_class is one of:
          N: normal, including expected-empty normal behavior
          A: abnormal but not connection-interrupting
          I: connection interruption / broker DISCONNECT
        """
        if pkt_name not in self.feedback_windows or parameter_name not in self.feedback_windows[pkt_name]:
            return
        if feedback_class not in {"N", "A", "I"}:
            feedback_class = "A"
        self.feedback_windows[pkt_name][parameter_name].append(feedback_class)
        if feedback_class == "N":
            self._record_stat(pkt_name, parameter_name, "normal_feedback")
        elif feedback_class == "A":
            self._record_stat(pkt_name, parameter_name, "abnormal_feedback")
        else:
            self._record_stat(pkt_name, parameter_name, "interruption_feedback")
        self._recompute_packet_energy(pkt_name)

    @staticmethod
    def _is_empty_response(response_raw):
        if isinstance(response_raw, str):
            return response_raw == ""
        return response_raw == b""

    @staticmethod
    def _is_mqtt_disconnect_response(raw_response):
        if isinstance(raw_response, bytes):
            raw_response = raw_response.hex()
        if not isinstance(raw_response, str) or len(raw_response) < 2:
            return False
        return raw_response.lower().startswith("e0")

    @staticmethod
    def _is_interruption_network_error(network_error):
        return network_error in {
            "ConnectionClosed",
            "ConnectionResetError",
            "BrokenPipeError",
            "ConnectionRefusedError",
            "BrokerExited",
        }

    def select_random_parameter(self, pkt_name):
        """
        Select a random parameter from the Mutation_Space based on normalized
        mutation energy distribution.
        """
        parameter_energy_dict = self.ms_parameters_energy[pkt_name]
        total = sum(parameter_energy_dict.values())
        normalized_energy = {param: energy / total for param, energy in parameter_energy_dict.items()}

        random_value = random.random()
        accumulated_energy = 0
        for param, energy in normalized_energy.items():
            accumulated_energy += energy
            if accumulated_energy >= random_value:
                self._record_parameter_selected(pkt_name, param)
                return param

        fallback_param = list(parameter_energy_dict.keys())[0]
        self._record_parameter_selected(pkt_name, fallback_param)
        return fallback_param

    def select_random_parameters(self, pkt_name, k):
        """
        Select k random parameters from the Mutation_Space based on normalized
        mutation energy distribution.
        """
        parameter_energy_dict = self.ms_parameters_energy[pkt_name]
        total = sum(parameter_energy_dict.values())
        normalized_energy = {param: energy / total for param, energy in parameter_energy_dict.items()}

        parameters = list(normalized_energy.keys())
        probabilities = list(normalized_energy.values())
        selected_parameters = random.choices(parameters, probabilities, k=k)
        for parameter_name in selected_parameters:
            self._record_parameter_selected(pkt_name, parameter_name)
        return selected_parameters

    def parse_response(
        self,
        response_code,
        response_raw,
        expect_response=True,
        reward_no_feedback_empty=False,
        network_error=None,
    ):
        """Update robust mutation energy from observed online feedback.

        Feedback classes:
          N: normal, including expected-empty packets (QoS0 PUBLISH, DISCONNECT)
          A: abnormal but non-interrupting (unexpected empty/timeout/mismatch)
          I: connection interruption, including broker DISCONNECT

        reward_no_feedback_empty is accepted for backward-compatible callers
        but is intentionally ignored by the robust model: expected-empty is
        normal, and unexpected-empty is abnormal.
        """
        empty_response = self._is_empty_response(response_raw)
        try:
            pkt_name = self.current_mutate_var["packet"]
            parameter_name = self.current_mutate_var["parameter"]
            if isinstance(parameter_name, str):
                if self.current_mutate_var["event"] == -1:
                    self._record_stat(pkt_name, parameter_name, "mutation_error")
                    self._record_feedback(pkt_name, parameter_name, "I")
                elif self._is_mqtt_disconnect_response(response_raw):
                    self._record_stat(pkt_name, parameter_name, "protocol_error_response")
                    self._record_feedback(pkt_name, parameter_name, "I")
                elif response_code == 1 or self._is_interruption_network_error(network_error):
                    self._record_stat(pkt_name, parameter_name, "response_error")
                    self._record_feedback(pkt_name, parameter_name, "I")
                elif response_code == -1:
                    self._record_stat(pkt_name, parameter_name, "response_error")
                    self._record_feedback(pkt_name, parameter_name, "A")
                elif empty_response:
                    if expect_response:
                        self._record_stat(pkt_name, parameter_name, "unexpected_empty")
                        self._record_stat(pkt_name, parameter_name, "empty_response_rewarded")
                        self._record_feedback(pkt_name, parameter_name, "A")
                    else:
                        self._record_stat(pkt_name, parameter_name, "expected_empty_normal")
                        self._record_stat(pkt_name, parameter_name, "skipped_no_feedback")
                        self._record_feedback(pkt_name, parameter_name, "N")
                elif response_raw:
                    self._record_stat(pkt_name, parameter_name, "normal_response")
                    self._record_feedback(pkt_name, parameter_name, "N")
                else:
                    return 1
        finally:
            self.current_mutate_var = {
                "status": False,
                "packet": None,
                "parameter": None,
                "event": None
            }

    def display_mutation_energy(self):
        for pkt_name, pkt_energy in self.ms_parameters_energy.items():
            print(f"{pkt_name}:")
            for parameter_name, parameter_energy in pkt_energy.items():
                print(f"    {parameter_name}: {parameter_energy}")


class ConstraintStateUnavailable(ValueError):
    """A stateful constraint cannot be materialized from the current history."""


class Mutation_Operator:
    def __init__(self):
        pass

    def radamsa_fuzz(self, orinal_value):
        def fuzz_one(value):
            try:
                p = Popen(['./radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)
                out = p.communicate(input=str(value).encode(), timeout=2)[0].decode(errors='replace')
                return out
            except Exception:
                return str(value)

        if isinstance(orinal_value, int):
            fuzzed_str = fuzz_one(orinal_value)
            try:
                fuzzed_str = int(fuzzed_str)
            except ValueError:
                pass
        elif isinstance(orinal_value, list):
            return [fuzz_one(value) for value in orinal_value]
        else:
            fuzzed_str = fuzz_one(orinal_value)

        return fuzzed_str

    def mutate_parameter_by_radamsa(self, seed_dict, parameter_name):
        # 通过radamsa对数据进行模糊
        if parameter_name not in seed_dict:
            seed_dict[parameter_name] = ""
        original_value = seed_dict[parameter_name]
        mutated_value = self.radamsa_fuzz(original_value)
        seed_dict[parameter_name] = mutated_value
        return original_value, mutated_value

    def process_hex_and_list(self, constraint_value):
        # 处理json中的16进制数
        if isinstance(constraint_value, str) and len(constraint_value) < 5:
            value = int(constraint_value, 16)
            constraint_value = value
        elif isinstance(constraint_value, list):
            if len(constraint_value) == 1:
                constraint_value = self.hex_to_string(constraint_value[0])
            else:
                return None

        return constraint_value

    def hex_to_string(self, hex_str):
        # 将十六进制字符串转换为字节数组
        bytes_object = bytes.fromhex(hex_str)
        # 将字节数组转换为字符串
        string = bytes_object.decode("utf-8")
        return string

    def is_hex_string(self, s):
        if not isinstance(s, str):
            return False
        # 检查字符串是否以 "0x" 开头并且后面的字符是有效的十六进制字符
        if s.startswith("0x") or s.startswith("0X"):
            s = s[2:]  # 去掉 "0x" 前缀
        try:
            int(s, 16)
            return True
        except ValueError:
            return False

    @classmethod
    def _normalize_constraint_scalar(cls, value):
        if isinstance(value, list):
            return [cls._normalize_constraint_scalar(item) for item in value]
        if isinstance(value, tuple):
            return tuple(cls._normalize_constraint_scalar(item) for item in value)
        if isinstance(value, str) and value.startswith(("0x", "0X")):
            return int(value, 16)
        if value == "Null":
            return "\x00"
        return value

    @staticmethod
    def _is_bit_vector(value):
        return isinstance(value, list) and len(value) == 4 and all(item in {0, 1} for item in value)

    @staticmethod
    def _encoded_integer(value):
        if not isinstance(value, (list, tuple)) or not value:
            return value
        result = 0
        try:
            for item in value:
                byte = item if isinstance(item, int) else int(str(item), 16)
                if not 0 <= byte <= 0xff:
                    return value
                result = (result << 8) | byte
        except (TypeError, ValueError):
            return value
        return result

    @classmethod
    def _constraint_length(cls, value):
        """Return the modeled wire length of a constrained value."""
        if isinstance(value, dict):
            total = 0
            for name, item in value.items():
                if name == "User_Property" and isinstance(item, dict):
                    total += sum(
                        5 + len(str(key).encode("utf-8"))
                        + len(str(property_value).encode("utf-8"))
                        for key, property_value in item.items()
                    )
                elif isinstance(item, dict):
                    total += 1 + cls._constraint_length(item)
                elif isinstance(item, str):
                    total += 3 + len(item.encode("utf-8"))
                elif isinstance(item, (list, tuple, bytes, bytearray)):
                    total += 1 + len(item)
                else:
                    total += 2
            return total
        if isinstance(value, str):
            return len(value.encode("utf-8"))
        try:
            return len(value)
        except TypeError:
            raise TypeError("value has no modeled length")

    @staticmethod
    def _string_with_length(length, current_value=None, character=None):
        """Build an exact UTF-8 byte-length value while retaining seed structure.

        Repeating the current value is important for structured fields such as
        MQTT topics: a seed containing level separators remains a deep topic at
        a boundary length without embedding a CVE-specific payload here.
        """
        length = max(0, int(length))
        if length == 0:
            return ""
        pattern = current_value if isinstance(current_value, str) and current_value else None
        if pattern is None:
            pattern = character if isinstance(character, str) and character else "A"
        encoded_pattern = pattern.encode("utf-8")
        repeats = (length + len(encoded_pattern) - 1) // len(encoded_pattern)
        raw = (encoded_pattern * repeats)[:length]
        value = raw.decode("utf-8", errors="ignore")
        missing = length - len(value.encode("utf-8"))
        return value + ("A" * missing)

    @staticmethod
    def _is_multi_wildcard_valid(value, wildcard="#"):
        if not isinstance(value, str):
            return False
        if wildcard not in value:
            return True
        return value.count(wildcard) == 1 and value.endswith(wildcard) and (
            value == wildcard or value[-2] == "/"
        )

    @staticmethod
    def _is_single_wildcard_valid(value, wildcard="+"):
        if not isinstance(value, str):
            return False
        return all(wildcard not in level or level == wildcard for level in value.split("/"))

    @classmethod
    def _is_shared_filter_valid(cls, value):
        if not isinstance(value, str) or not value.startswith("$share/"):
            return False
        remainder = value[len("$share/"):]
        if "/" not in remainder:
            return False
        group, topic_filter = remainder.split("/", 1)
        return bool(group) and "+" not in group and "#" not in group and bool(topic_filter)

    def constraint_holds(self, value, constraint_property, constraint_operator=None,
                         constraint_value=None, present=True):
        """Evaluate one modeled constraint using the same semantics as generation."""
        if constraint_property == "Status":
            if constraint_value == "SET":
                return present and value is not None
            if constraint_value == "UNSET":
                return not present or value is None
            if constraint_value == "NEW_UNUSED":
                identifier = self._encoded_integer(value)
                in_flight = getattr(self, "phase_var", {}).get(
                    "In_Flight_Packet_Identifiers", set())
                return present and identifier not in [None, 0, ""] and identifier not in in_flight
            if constraint_value == "RETRANSMISSION":
                identifier = self._encoded_integer(value)
                in_flight = set(getattr(self, "phase_var", {}).get(
                    "In_Flight_Packet_Identifiers", set()))
                history = getattr(self, "phase_var", {}).get(
                    "Packet_History", {}).get("PUBLISH", [])
                historical = {
                    self._encoded_integer(packet.get("Packet_Identifier"))
                    for packet in history if isinstance(packet, dict)
                }
                return present and identifier not in [None, 0, ""] \
                    and identifier in in_flight and identifier in historical
            if constraint_value == "Unacknowledged":
                identifier = self._encoded_integer(value)
                in_flight = getattr(self, "phase_var", {}).get(
                    "In_Flight_Packet_Identifiers", set())
                return present and identifier in in_flight
            if constraint_value == "NEW_UNIQUE":
                assigned = getattr(self, "phase_var", {}).get(
                    "Assigned_Client_Identifiers", set())
                return present and value not in [None, ""] and value not in assigned
            if constraint_value == "ERROR":
                return False
            return False

        if constraint_property == "Encoding":
            if not isinstance(value, str) or "\x00" in value:
                return False
            try:
                value.encode("utf-8")
                return True
            except UnicodeError:
                return False

        if constraint_property == "Order":
            return list(value or []) == list(self._normalize_constraint_scalar(constraint_value))

        if constraint_property in {"Length", "Length-Relation"}:
            try:
                value = self._constraint_length(value)
            except TypeError:
                return False

        if constraint_property == "Value" and isinstance(value, dict) \
                and isinstance(self._normalize_constraint_scalar(constraint_value), int):
            value = len(value)

        expected = self._normalize_constraint_scalar(constraint_value)
        operator = constraint_operator
        if isinstance(expected, int) and constraint_property in {"Value", "Relation"}:
            value = self._encoded_integer(value)
        try:
            if operator == "=":
                if constraint_property == "Value" and isinstance(expected, list) and \
                        not self._is_bit_vector(expected) and not isinstance(value, (list, tuple)):
                    return value in expected
                return value == expected
            if operator == "!=":
                if constraint_property == "Value" and isinstance(expected, list) and \
                        not self._is_bit_vector(expected) and not isinstance(value, (list, tuple)):
                    return value not in expected
                return value != expected
            if operator == ">":
                return value > expected
            if operator == "<":
                return value < expected
            if operator == ">=":
                return value >= expected
            if operator == "<=":
                return value <= expected
            if operator == "in":
                if isinstance(expected, str) and isinstance(value, str):
                    return all(char in expected for char in value)
                return value in expected
            if operator == "all in":
                return isinstance(value, (list, tuple)) and all(
                    item in expected for item in value)
            if operator == "not in":
                if isinstance(expected, str) and isinstance(value, str):
                    return all(char not in expected for char in value)
                return value not in expected
            if operator == "contains_any":
                return isinstance(value, str) and any(token in value for token in expected)
            if operator == "not contains_any":
                return isinstance(value, str) and all(token not in value for token in expected)
            if operator == "start":
                return isinstance(value, str) and value.startswith(expected)
            if operator == "multi_wildcard_valid":
                return self._is_multi_wildcard_valid(value, expected)
            if operator == "single_wildcard_valid":
                return self._is_single_wildcard_valid(value, expected)
            if operator == "shared_filter_valid":
                return self._is_shared_filter_valid(value) is bool(expected)
        except (TypeError, ValueError):
            return False
        raise ValueError("Unsupported constraint operator: {}".format(operator))

    @classmethod
    def _different_value(cls, expected, current_value=None):
        if isinstance(expected, list):
            if isinstance(current_value, (list, tuple)) or cls._is_bit_vector(expected):
                value = list(expected)
                if value:
                    value[-1] = (value[-1] + 1) & 0xff if isinstance(value[-1], int) else "invalid"
                else:
                    value = [1]
                return value
            if all(isinstance(item, int) for item in expected):
                return max(expected) + 1 if expected else 0
            return "invalid"
        if isinstance(expected, bool):
            return not expected
        if isinstance(expected, int):
            return expected + 1
        if expected is None:
            return "present"
        return str(expected) + "_invalid"

    def generate_constraint_value(self, constraint_property, constraint_operator=None,
                                  constraint_value=None, current_value=None,
                                  violate=False, present=True):
        """Generate a value that satisfies or violates one modeled constraint.

        The result is derived from the operator and boundary in the JSON model;
        callers do not need field- or CVE-specific payload recipes.
        """
        expected = self._normalize_constraint_scalar(constraint_value)

        if constraint_property == "Status":
            if expected == "SET":
                return None if violate else (current_value if current_value is not None else 1)
            if expected == "UNSET":
                return (current_value if current_value is not None else 1) if violate else None
            if expected == "NEW_UNUSED":
                in_flight = set(getattr(self, "phase_var", {}).get(
                    "In_Flight_Packet_Identifiers", set()))
                if violate:
                    reused = sorted(identifier for identifier in in_flight if identifier)
                    if reused:
                        return reused[0]
                    raise ConstraintStateUnavailable(
                        "NEW_UNUSED violation requires an identifier from a packet "
                        "that was actually sent and remains in flight")
                current_identifier = self._encoded_integer(current_value)
                if current_identifier not in [None, 0, ""] and current_identifier not in in_flight:
                    return current_value
                for identifier in range(1, 0x10000):
                    if identifier not in in_flight:
                        return identifier
                raise ValueError("No unused MQTT Packet Identifier remains")
            if expected == "RETRANSMISSION":
                in_flight = set(getattr(self, "phase_var", {}).get(
                    "In_Flight_Packet_Identifiers", set()))
                history = getattr(self, "phase_var", {}).get(
                    "Packet_History", {}).get("PUBLISH", [])
                for packet in reversed(history):
                    if not isinstance(packet, dict):
                        continue
                    candidate = packet.get("Packet_Identifier")
                    identifier = self._encoded_integer(candidate)
                    if identifier and identifier in in_flight:
                        return copy.deepcopy(candidate)
                raise ConstraintStateUnavailable(
                    "RETRANSMISSION requires a previously sent, unacknowledged PUBLISH")
            if expected == "Unacknowledged":
                return self.generate_binary_payload(2) if violate else current_value
            if expected == "NEW_UNIQUE":
                assigned = self.phase_var.setdefault(
                    "Assigned_Client_Identifiers", set())
                if violate:
                    return sorted(assigned)[0] if assigned else "existing-client"
                candidate = str(current_value or "assigned-client")
                suffix = 1
                while candidate in assigned:
                    candidate = "assigned-client-{}".format(suffix)
                    suffix += 1
                return candidate
            if expected == "ERROR":
                return self.radamsa_fuzz(str(current_value or "MQTT")) if not violate else current_value
            raise ValueError("Unsupported Status constraint: {}".format(expected))

        if constraint_property == "Encoding":
            if violate:
                base = current_value if isinstance(current_value, str) else ""
                return base + "\x00" if "\x00" not in base else base
            base = current_value if isinstance(current_value, str) else "MQTT"
            return base.replace("\x00", "")

        if constraint_property == "Order":
            order = list(expected)
            if violate and len(order) > 1:
                order[0], order[1] = order[1], order[0]
            return order

        if constraint_property in {"Length", "Length-Relation"}:
            boundary = int(expected)
            if violate:
                target_lengths = {
                    "=": boundary + 1,
                    "!=": boundary,
                    ">": boundary,
                    "<": boundary,
                    ">=": max(0, boundary - 1),
                    "<=": boundary + 1,
                }
            else:
                target_lengths = {
                    "=": boundary,
                    "!=": boundary + 1,
                    ">": boundary + 1,
                    "<": max(0, boundary - 1),
                    ">=": boundary,
                    "<=": boundary,
                }
            if constraint_operator not in target_lengths:
                raise ValueError("Unsupported length operator: {}".format(constraint_operator))
            target_length = target_lengths[constraint_operator]
            if constraint_property == "Length-Relation":
                fill = current_value[0] if isinstance(current_value, (list, tuple)) \
                    and current_value else 0
                return [copy.deepcopy(fill) for _ in range(target_length)]
            return self._string_with_length(target_length, current_value)

        operator = constraint_operator
        if violate:
            if operator == "=":
                return self._different_value(expected, current_value)
            if operator == "!=":
                return copy.deepcopy(expected)
            if operator == ">":
                return expected
            if operator == "<":
                return expected
            if operator == ">=":
                return expected - 1
            if operator == "<=":
                return expected + 1
            if operator == "in":
                if isinstance(expected, (list, tuple)) and expected and all(
                        isinstance(item, int) for item in expected):
                    candidate = 0
                    while candidate in expected:
                        candidate += 1
                    return candidate
                excluded = expected if isinstance(expected, str) else "".join(map(str, expected))
                return self._string_with_length(max(1, len(str(current_value or ""))), "!", "!") \
                    if "!" not in excluded else "~"
            if operator == "all in":
                values = list(current_value) if isinstance(current_value, (list, tuple)) else [0]
                candidate = 0
                while candidate in expected:
                    candidate += 1
                values[-1] = candidate
                return values
            if operator == "not in":
                return expected[0] if expected else ""
            if operator == "contains_any":
                value = str(current_value or "mqtt/topic")
                for token in expected:
                    value = value.replace(token, "")
                return value
            if operator == "not contains_any":
                return str(current_value or "mqtt/topic") + str(expected[0])
            if operator == "start":
                return "!" + str(current_value or expected)
            if operator == "multi_wildcard_valid":
                return str(expected) + "/"
            if operator == "single_wildcard_valid":
                return str(expected) + "x"
            if operator == "shared_filter_valid":
                return "$share//" + str(current_value or "topic")
        else:
            if operator == "=":
                if constraint_property == "Value" and isinstance(expected, list) and \
                        not self._is_bit_vector(expected) and not isinstance(current_value, (list, tuple)):
                    return copy.deepcopy(expected[0]) if expected else None
                return copy.deepcopy(expected)
            if operator == "!=":
                return self._different_value(expected, current_value)
            if operator == ">":
                return expected + 1
            if operator == "<":
                return expected - 1
            if operator in {">=", "<="}:
                return expected
            if operator == "in":
                return expected[0] if expected else ""
            if operator == "all in":
                size = len(current_value) if isinstance(current_value, (list, tuple)) else 1
                return [copy.deepcopy(expected[0]) for _ in range(size)] if expected else []
            if operator == "not in":
                return "!" if "!" not in expected else "~"
            if operator == "contains_any":
                return str(current_value or "topic") + str(expected[0])
            if operator == "not contains_any":
                value = str(current_value or "mqtt/topic")
                for token in expected:
                    value = value.replace(token, "")
                return value
            if operator == "start":
                return str(expected) + str(current_value or "topic")
            if operator == "multi_wildcard_valid":
                return "topic/" + str(expected)
            if operator == "single_wildcard_valid":
                return "topic/" + str(expected) + "/tail"
            if operator == "shared_filter_valid":
                return "$share/group/topic"
        raise ValueError("Unsupported constraint operator: {}".format(operator))

    def mutate_data_to_template(self, constraint, packet_data):
        parameter_name = constraint["ParameterName"]
        constraint_property = constraint["Property"]
        if constraint_property == "Value" or constraint_property == "Length":
            constraint_operator = constraint["Constraint"][0]
            constraint_value = constraint["Constraint"][1]
        elif constraint_property == "Status":
            constraint_value = constraint["Constraint"]
        elif constraint_property == "Encoding":
            constraint_value = constraint["Constraint"]
        elif constraint_property == "Relation":
            constraint_operator = constraint["Constraint"][0]
            constraint_relation_parameter = constraint["Constraint"][1][0]
            constraint_relation_value = constraint["Constraint"][1][1]
        else:
            exit(f"unsupported constraint: {constraint}")

        if constraint_property == "Value":
            # if constraint_value == "Null":
            #     self.generate_string()
            # Generate packet data satisfying the constraint
            value = self.mutate_value_constraint(constraint_operator, constraint_value, packet_data)
        elif constraint_property == "Length":
            # Generate packet data satisfying the constraint
            value = self.generate_string(constraint_operator, constraint_value, is_mutate=True)
        elif constraint_property == "Status":
            # Generate packet data satisfying the constraint
            if constraint_value == "SET":
                value = None
            elif constraint_value == "UNSET":
                # 对于MQTT, 这只会涉及string类型的数据
                value = self.generate_string("=", random.randint(1, 10))
            elif constraint_value == "ERROR":
                value = self.radamsa_fuzz(packet_data[parameter_name])
            elif constraint_value == "NEW_UNUSED":
                value = 0
            else:
                # Unsupported operator
                return None
        elif constraint_property == "Encoding":
            # Generate packet data satisfying the constraint
            value = self.radamsa_fuzz(packet_data[parameter_name])
        # elif constraint_property == "Length-Relation":
        #     # Generate packet data satisfying the constraint
        #     if constraint_value == "SET":
        #         value = packet_data[constraint_relation_parameter] + constraint_relation_value
        #     elif constraint_value == "UNSET":
        #         value = packet_data[constraint_relation_parameter].replace(constraint_relation_value, "")
        #     else:
        #         # Unsupported operator
        #         return None
        else:
            # Unsupported operator
            return None

    def mutate_value_constraint(self, constraint_operator, constraint_value, current_value=None):
        return self.generate_constraint_value(
            "Value", constraint_operator, constraint_value,
            current_value=current_value, violate=True)

    def replace_value_constraint(self, constraint_operator, constraint_value, current_value=None):
        return self.generate_constraint_value(
            "Value", constraint_operator, constraint_value,
            current_value=current_value, violate=False)

    def generate_string(self, operator, length, character=None, not_used_charater=None, is_mutate = False):
        if character is None:
            character = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/#$%@^&*()_+{}[]:;<>?|'
            if not_used_charater is not None:
                character = [c for c in character if c not in not_used_charater]
        if character is not None and not_used_charater is not None:
            character = [c for c in character if c not in not_used_charater]

        if is_mutate is False:
            if operator == '=':
                return ''.join(random.choice(character) for _ in range(length))
            elif operator == '>':
                return ''.join(random.choice(character) for _ in range(random.randint(length + 1, length * 2)))
            elif operator == '<':
                return ''.join(random.choice(character) for _ in range(random.randint(0, length - 1)))
            elif operator == '>=':
                return ''.join(random.choice(character) for _ in range(random.randint(length, length * 2)))
            elif operator == '<=':
                return ''.join(random.choice(character) for _ in range(random.randint(0, length)))
            elif operator == '!=':
                if length == 0:
                    return ''.join(random.choice(character) for _ in range(random.randint(1, length + 1)))
                elif length == 1:
                    return ''.join(random.choice(character) for _ in range(random.randint(0, length)))
                else:
                    return ''.join(random.choice(character) for _ in range(random.randint(1, length)))
            else:
                return "Invalid operator"
        else:
            if operator == "=":
                if length == 0:
                    return ""
                else:
                    return ''.join(random.choice(character) for _ in range(random.randint(length + 1, length * 2)))
            elif operator == ">":
                return ''.join(random.choice(character) for _ in range(random.randint(0, length - 1)))
            elif operator == "<":
                return ''.join(random.choice(character) for _ in range(random.randint(length + 1, length * 2)))
            elif operator == ">=":
                return ''.join(random.choice(character) for _ in range(random.randint(length, length * 2)))
            elif operator == "<=":
                return ''.join(random.choice(character) for _ in range(random.randint(length + 1, length * 2)))
            elif operator == "!=":
                return ''.join(random.choice(character) for _ in range(length))
            else:
                return "Invalid operator"

    def gain_constraint_var(self, constraint_dict):
        constraint_parameter = constraint_dict["PacketInfo"]["ParameterName"]
        constraint_property = constraint_dict["PacketInfo"]["Property"]

        if constraint_property in ["Value", "Relation", "Length-Relation", "Length"]:
            constraint_operator = constraint_dict["PacketInfo"]["Constraint"][0]
            if len(constraint_dict["PacketInfo"]["Constraint"]) == 2:
                if constraint_property in ["Length-Relation", "Relation"]:
                    constraint_relation_packetname = constraint_dict["PacketInfo"]["Constraint"][1][0]
                    constraint_relation_parametername = constraint_dict["PacketInfo"]["Constraint"][1][1]
                    try:
                        constraint_value = self.phase_var["Pkt_Parameter_Dict"][constraint_relation_packetname][constraint_relation_parametername]
                    except (KeyError, TypeError):
                        if hasattr(self, "_get_phase_parameter_value"):
                            constraint_value = self._get_phase_parameter_value(
                                constraint_relation_packetname, constraint_relation_parametername)
                        else:
                            raise
                    if constraint_value in [None, ""] and hasattr(
                            self, "_get_phase_parameter_value"):
                        constraint_value = self._get_phase_parameter_value(
                            constraint_relation_packetname,
                            constraint_relation_parametername)

                    return constraint_operator, constraint_value, constraint_relation_packetname, constraint_relation_parametername
                else:
                    constraint_value = constraint_dict["PacketInfo"]["Constraint"][1]

                    return constraint_operator, constraint_value
            elif len(constraint_dict["PacketInfo"]["Constraint"]) == 3:
                constraint_relation_packetname = constraint_dict["PacketInfo"]["Constraint"][1]
                constraint_relation_parametername = constraint_dict["PacketInfo"]["Constraint"][2]
                try:
                    constraint_value = self.phase_var["Pkt_Parameter_Dict"][constraint_relation_packetname][constraint_relation_parametername]
                except (KeyError, TypeError):
                    if hasattr(self, "_get_phase_parameter_value"):
                        constraint_value = self._get_phase_parameter_value(
                            constraint_relation_packetname, constraint_relation_parametername)
                    else:
                        raise
                if constraint_value in [None, ""] and hasattr(
                        self, "_get_phase_parameter_value"):
                    constraint_value = self._get_phase_parameter_value(
                        constraint_relation_packetname,
                        constraint_relation_parametername)

                return constraint_operator, constraint_value, constraint_relation_packetname, constraint_relation_parametername

        elif constraint_property in ["Status", "Encoding"]:
            constraint_value = constraint_dict["PacketInfo"]["Constraint"]

            return constraint_value
        else:
            exit(f"replace_compliance_data_to_templeate error:\n {constraint_dict}")

    def generate_binary_payload(self, byteLength, maxBits = 8, minValue = 0):
        return ["%.2x" % max(minValue, random.getrandbits(maxBits)) for i in range(byteLength)]

    def generate_random_num(self):
        return random.choice([random.randint(0, 10),
                              random.randint(10, 100)])
        # return random.choice([random.randint(0, 10),
        #                       random.randint(10, 100),
        #                       random.randint(100, 1000),
        #                       random.randint(1000, 10000),
        #                       random.randint(10000, 100000)])


class Sequence_Operator(Mutation_Operator):
    def __init__(self, phase_var):
        super().__init__()
        self.phase_var = phase_var

    def _default_relation_value(self, packet_name, parameter_name):
        """Return a safe compliant fallback when a historical packet is absent.

        In live fuzzing, broker responses are decoded into
        phase_var["Pkt_Parameter_Dict"].  Offline dry-runs and unexpected
        broker replies can leave a referenced packet/field unavailable; the
        fuzzer should still be able to instantiate a packet instead of
        terminating with SystemExit/KeyError.
        """
        if parameter_name == "Packet_Identifier":
            return self.phase_var.get("Packet_Identifier") or self.generate_binary_payload(2)
        if parameter_name == "Topic_Alias_Maximum":
            return 1
        if parameter_name in ["Maximum_Qos", "Maximum_QoS"]:
            return self.phase_var.get("Qos", 0) if self.phase_var.get("Qos") in [0, 1, 2] else 1
        if parameter_name == "Maximum_Will_Qos":
            return self.phase_var.get("SUT_Capabilities", {}).get(
                "Maximum_Will_Qos", 2)
        if parameter_name == "Maximum_Packet_Size":
            return 65535
        if parameter_name in ["Receive_Maximum"]:
            return 1
        return self.generate_random_num()

    def _default_status_value(self, packet_name, parameter_name):
        if parameter_name == "Maximum_Packet_Size":
            return self._default_relation_value(packet_name, parameter_name)
        return 1

    def _get_phase_parameter_value(self, packet_name, parameter_name):
        if isinstance(packet_name, str) and packet_name.endswith("]") and "[" in packet_name:
            base_name, raw_index = packet_name[:-1].rsplit("[", 1)
            try:
                indexed_packet = self.phase_var.get(
                    "Packet_History", {}).get(base_name, [])[int(raw_index)]
                value = indexed_packet.get(parameter_name)
                if value not in [None, ""]:
                    return value
            except (ValueError, IndexError, TypeError):
                packet_name = base_name
        pkt_dict = self.phase_var.get("Pkt_Parameter_Dict", {})
        value = pkt_dict.get(packet_name, {}).get(parameter_name)
        if value in [None, ""] and parameter_name == "Maximum_Qos":
            value = pkt_dict.get(packet_name, {}).get("Maximum_QoS")
        if value in [None, ""] and parameter_name == "Maximum_QoS":
            value = pkt_dict.get(packet_name, {}).get("Maximum_Qos")
        if value in [None, ""]:
            value = self._default_relation_value(packet_name, parameter_name)
        if parameter_name == "Packet_Identifier" and isinstance(value, str) and len(value) >= 4:
            value = [value[0:2], value[2:4]]
        return value

    def replace_compliance_data_to_templeate(self, constraint_dict, packet_data):
        info = constraint_dict["PacketInfo"]
        parameter = info["ParameterName"]
        if parameter == "ALL":
            packet_data["__packet_status_constraint__"] = info["Constraint"]
            for additional in info.get("AdditionalConstraints", []):
                self.replace_compliance_data_to_templeate(
                    {"PacketInfo": additional}, packet_data)
            return 0
        property_name = info["Property"]
        current = packet_data.get(parameter)
        if property_name in {"Value", "Length"}:
            operator, expected = self.gain_constraint_var(constraint_dict)
        elif property_name in {"Relation", "Length-Relation"}:
            operator, expected, _, _ = self.gain_constraint_var(constraint_dict)
        else:
            operator = None
            expected = self.gain_constraint_var(constraint_dict)
        if property_name == "Status" and expected == "Unacknowledged":
            value = copy.deepcopy(
                self.phase_var.get("Packet_Identifier")
                or self._default_relation_value(info["PacketName"], parameter))
            identifier = self._encoded_integer(value)
            if identifier:
                self.phase_var.setdefault(
                    "In_Flight_Packet_Identifiers", set()).add(identifier)
                state_name = "Unacknowledged_{}_Identifiers".format(
                    info.get("PacketName", "PACKET"))
                self.phase_var.setdefault(state_name, set()).add(identifier)
        elif property_name == "Status" and expected == "SET" and current in [None, ""]:
            value = self._default_status_value(info["PacketName"], parameter)
        else:
            value = self.generate_constraint_value(
                property_name, operator, expected, current_value=current,
                violate=False, present=parameter in packet_data)
        packet_data[parameter] = value
        for additional in info.get("AdditionalConstraints", []):
            self.replace_compliance_data_to_templeate(
                {"PacketInfo": additional}, packet_data)
        return 0

    def mutate_data_to_template(self, constraint_dict, packet_data):
        info = constraint_dict["PacketInfo"]
        parameter = info["ParameterName"]
        for additional in info.get("AdditionalConstraints", []):
            self.replace_compliance_data_to_templeate(
                {"PacketInfo": additional}, packet_data)
        if parameter == "ALL":
            packet_data["__packet_status_constraint__"] = (
                "SET" if info["Constraint"] == "ERROR" else "ERROR")
            return 0
        property_name = info["Property"]
        current = packet_data.get(parameter)
        if property_name in {"Value", "Length"}:
            operator, expected = self.gain_constraint_var(constraint_dict)
        elif property_name in {"Relation", "Length-Relation"}:
            operator, expected, _, _ = self.gain_constraint_var(constraint_dict)
        else:
            operator = None
            expected = self.gain_constraint_var(constraint_dict)
        if property_name == "Status" and expected == "Unacknowledged":
            acknowledged = self.phase_var.get("Packet_Identifier") or ["00", "01"]
            value = copy.deepcopy(acknowledged)
            if isinstance(value, list) and value:
                value[-1] = "02" if str(value[-1]).lower() != "02" else "03"
            else:
                value = ["00", "02"]
        elif property_name == "Relation" and operator == "=":
            relation_packet = info.get("Constraint", [None, [None]])[1][0]
            value = None
            if isinstance(relation_packet, str) and relation_packet.endswith("]") \
                    and "[" in relation_packet:
                base_name, raw_index = relation_packet[:-1].rsplit("[", 1)
                history = self.phase_var.get("Packet_History", {}).get(base_name, [])
                try:
                    index = int(raw_index)
                    alternatives = [
                        packet.get(info["Constraint"][1][1])
                        for other_index, packet in enumerate(history)
                        if other_index != index and isinstance(packet, dict)
                    ]
                    alternatives = [item for item in alternatives if item not in [None, ""]]
                    if alternatives:
                        value = copy.deepcopy(alternatives[0])
                except (TypeError, ValueError):
                    pass
            if value is None:
                value = self.generate_constraint_value(
                    property_name, operator, expected, current_value=current,
                    violate=True, present=parameter in packet_data)
        else:
            value = self.generate_constraint_value(
                property_name, operator, expected, current_value=current,
                violate=True, present=parameter in packet_data)
        packet_data[parameter] = value
        return 0


class Parameter_Operator(Mutation_Operator):
    UPPER_BOUNDARY_OFFSETS = list(range(257))
    COLLECTION_ALIASES = {
        "Properties": "Property",
        "WillProperties": "WillProperty",
    }
    PACKET_PROPERTY_SUPPORT = {
        "CONNECT": (
            "Session_Expiry_Interval", "Receive_Maximum", "Maximum_Packet_Size",
            "Topic_Alias_Maximum", "Request_Response_Information",
            "Request_Problem_Information", "User_Property",
            "Authentication_Method", "Authentication_Data",
        ),
        "CONNACK": (
            "Session_Expiry_Interval", "Receive_Maximum", "Maximum_QoS",
            "Retain_Available", "Maximum_Packet_Size", "Assigned_Client_Identifier",
            "Topic_Alias_Maximum", "User_Property", "Wildcard_Subscription_Available",
            "Subscription_Identifier_Available", "Shared_Subscription_Available",
            "Server_Keep_Alive", "Response_Information", "Server_Reference",
            "Authentication_Method", "Authentication_Data",
        ),
        "PUBLISH": (
            "Payload_Format_Indicator", "Message_Expiry_Interval", "Topic_Alias",
            "Response_Topic", "Correlation_Data", "User_Property",
            "Subscription_Identifier", "Content_Type",
        ),
        "PUBACK": ("Reason_String", "User_Property"),
        "PUBREC": ("Reason_String", "User_Property"),
        "PUBREL": ("Reason_String", "User_Property"),
        "PUBCOMP": ("Reason_String", "User_Property"),
        "SUBSCRIBE": ("Subscription_Identifier", "User_Property"),
        "SUBACK": ("Reason_String", "User_Property"),
        "UNSUBSCRIBE": ("User_Property",),
        "UNSUBACK": ("Reason_String", "User_Property"),
        "DISCONNECT": (
            "Session_Expiry_Interval", "Reason_String", "User_Property",
            "Server_Reference",
        ),
        "AUTH": (
            "Authentication_Method", "Authentication_Data", "Reason_String",
            "User_Property",
        ),
    }
    PROPERTY_NAMES = frozenset(
        name for names in PACKET_PROPERTY_SUPPORT.values() for name in names
    )

    def __init__(self, config, phase_var=None):
        super().__init__()
        self.phase_var = phase_var if phase_var is not None else {}
        self.parameter_constraint = {
            "CONNECT": [],
            "CONNACK": [],
            "AUTH": [],
            "PUBLISH": [],
            "PUBACK": [],
            "PUBREC": [],
            "PUBREL": [],
            "PUBCOMP": [],
            "SUBSCRIBE": [],
            "SUBACK": [],
            "UNSUBSCRIBE": [],
            "UNSUBACK": [],
            "PINGREQ": [],
            "PINGRESP": [],
            "DISCONNECT": []
        }
        self.load_parameter_constraint(config["parameter_constraints_json_path"])
        self.current_packet_name = None

    def print_constraint_info(self):
        # 打印每个数据包中约束的数量
        for pkt_name, pkt_cons in self.parameter_constraint.items():
            print(f"{pkt_name}: {len(pkt_cons)}")

    def load_parameter_constraint(self, file_path):
        """
        Load parameter constraints from a JSON file.

        Args:
        - file_path: Path to the JSON file containing parameter constraints.

        Returns:
        - Dictionary containing parameter constraints.
        """
        # try:
        with open(file_path, "r") as file:
            parameter_constraints = json.load(file)
        # except FileNotFoundError:
        #     parameter_constraints = {}

        for constraint in parameter_constraints:
            if str(constraint.get("Role", "")).startswith("SERVER_"):
                continue
            for raw_spec in constraint["Parameter"]:
                target_names = {
                    item["PacketName"]
                    for item in raw_spec.get("Specification", [])
                }
                expanded_names = set(self.parameter_constraint) if "ALL" in target_names else target_names
                if any(
                    item.get("PacketName") == "ALL"
                    and item.get("ParameterName") in {"Properties", "Property_Length"}
                    for item in raw_spec.get("Specification", [])
                    + raw_spec.get("Pre-Condition", [])
                ):
                    expanded_names &= set(self.PACKET_PROPERTY_SUPPORT)
                for packet_name in expanded_names:
                    if packet_name not in self.parameter_constraint:
                        continue
                    spec = copy.deepcopy(raw_spec)
                    spec["Specification"] = [
                        item for item in spec.get("Specification", [])
                        if item["PacketName"] in {packet_name, "ALL"}
                    ]
                    spec["Pre-Condition"] = [
                        item for item in spec.get("Pre-Condition", [])
                        if item["PacketName"] in {packet_name, "ALL"}
                    ]
                    for item in spec["Specification"] + spec["Pre-Condition"]:
                        if item["PacketName"] == "ALL":
                            item["PacketName"] = packet_name
                    if spec["Specification"]:
                        self.parameter_constraint[packet_name].append(spec)

    def test_constraint_mutate(self):
        i = 0
        for pkt_name, pkt_cons in self.parameter_constraint.items():
            for constraint in pkt_cons:
                print(constraint)
                print(i)
                i += 1
                self.mutate_from_constraint(pkt_name, constraint)

    def _structural_pattern_for(self, packet_name, parameter_name, fallback):
        """Derive a compact structural pattern from related field constraints."""
        separators = []
        for rule in self.parameter_constraint.get(packet_name, []):
            for item in rule.get("Specification", []):
                if item.get("ParameterName") != parameter_name or item.get("Property") != "Value":
                    continue
                raw = item.get("Constraint")
                if not isinstance(raw, list) or len(raw) != 2:
                    continue
                operator, expected = raw
                if operator in {"multi_wildcard_valid", "single_wildcard_valid", "shared_filter_valid"}:
                    separators.append("/")
                values = expected if isinstance(expected, list) else [expected]
                for value in values:
                    if isinstance(value, str):
                        separators.extend(char for char in value if not char.isalnum() and char not in {"#", "+"})
        if separators:
            counts = {separator: separators.count(separator) for separator in set(separators)}
            return max(sorted(counts), key=counts.get)
        return fallback

    def _maximum_length_for(self, packet_name, parameter_name):
        maximum = None
        for rule in self.parameter_constraint.get(packet_name, []):
            for item in rule.get("Specification", []):
                if item.get("ParameterName") != parameter_name or item.get("Property") != "Length":
                    continue
                raw = item.get("Constraint")
                if isinstance(raw, list) and len(raw) == 2 and raw[0] in {"<", "<="} \
                        and isinstance(raw[1], int):
                    candidate = raw[1] - 1 if raw[0] == "<" else raw[1]
                    maximum = candidate if maximum is None else min(maximum, candidate)
        return maximum

    def constraint_parameter_value(self, packet_data, parameter_name):
        """Resolve an ICM parameter name to the representation consumed by coders."""
        if parameter_name in packet_data:
            value = packet_data[parameter_name]
            return value, value is not None
        alias = self.COLLECTION_ALIASES.get(parameter_name, parameter_name)
        value = packet_data.get(alias)
        return value, alias in packet_data and value is not None

    @classmethod
    def _storage_parameter_name(cls, parameter_name):
        # WillProperties also needs an explicit model-side absence marker;
        # ConnectPayload uses mutation context to omit its wire field.
        return cls.COLLECTION_ALIASES.get(parameter_name, parameter_name)

    def _property_candidates(self, packet_name, packet_data):
        supported = self.PACKET_PROPERTY_SUPPORT.get(packet_name, ())
        from_template = [name for name in supported if name in packet_data]
        return from_template or list(supported)

    def _relation_value(self, packet_name, parameter_name):
        packet_values = self.phase_var.get("Pkt_Parameter_Dict", {}).get(packet_name, {})
        value = packet_values.get(parameter_name)
        if value in [None, ""] and parameter_name == "Maximum_Packet_Size":
            return 65535
        return self._encoded_integer(value)

    def _nonempty_property_collection(self, packet_name, packet_data):
        candidates = self._property_candidates(packet_name, packet_data)
        if not candidates:
            raise ValueError("Packet has no modeled property field: {}".format(packet_name))
        property_name = candidates[0]
        property_value = self.generate_property_value(property_name)
        packet_data.pop(property_name, None)
        return {property_name: property_value}

    def _oversized_property_collection(self, packet_name, packet_data, minimum_length):
        supported = self.PACKET_PROPERTY_SUPPORT.get(packet_name, ())
        if "User_Property" not in supported:
            raise ValueError("Packet has no variable-length property: {}".format(packet_name))
        packet_data.pop("User_Property", None)
        value_length = max(1, int(minimum_length))
        return {"User_Property": {"k": self._string_with_length(value_length, "v")}}

    @staticmethod
    def _is_empty_collection_constraint(specification):
        return (
            specification.get("ParameterName") == "Properties"
            and specification.get("Property") == "Value"
            and specification.get("Constraint") == ["=", 0]
        )

    def _length_bounds_for(self, packet_name, parameter_name):
        minimum = 0
        maximum = None
        upper_specification = None
        for rule in self.parameter_constraint.get(packet_name, []):
            for item in rule.get("Specification", []):
                if item.get("ParameterName") != parameter_name or item.get("Property") != "Length":
                    continue
                raw = item.get("Constraint")
                if not isinstance(raw, list) or len(raw) != 2 or not isinstance(raw[1], int):
                    continue
                operator, boundary = raw
                if operator in {">", ">="}:
                    candidate = boundary + 1 if operator == ">" else boundary
                    minimum = max(minimum, candidate)
                elif operator in {"<", "<="}:
                    candidate = boundary - 1 if operator == "<" else boundary
                    if maximum is None or candidate < maximum:
                        maximum = candidate
                        upper_specification = item
        return minimum, maximum, upper_specification

    def _apply_upper_boundary_companion(self, packet_name, selected, packet_data,
                                        boundary_offset=None):
        if not self._is_empty_collection_constraint(selected):
            return None
        candidates = []
        for parameter_name in packet_data:
            if parameter_name in self.PROPERTY_NAMES or parameter_name.startswith("__"):
                continue
            minimum, maximum, specification = self._length_bounds_for(
                packet_name, parameter_name)
            if maximum is not None and specification is not None:
                candidates.append((maximum, parameter_name, minimum, specification))
        if not candidates:
            return None
        maximum, parameter_name, minimum, specification = max(
            candidates, key=lambda item: (item[0], item[1]))
        offset = random.choice(self.UPPER_BOUNDARY_OFFSETS) \
            if boundary_offset is None else boundary_offset
        if offset not in self.UPPER_BOUNDARY_OFFSETS:
            raise ValueError("Unsupported boundary offset: {}".format(offset))
        target_length = max(minimum, maximum - offset)
        pattern = self._structural_pattern_for(
            packet_name, parameter_name, packet_data.get(parameter_name))
        packet_data[parameter_name] = self._string_with_length(
            target_length, pattern, character="A")
        return {
            "constraint": copy.deepcopy(specification),
            "parameter": parameter_name,
            "boundary_offset": offset,
            "value_length": len(packet_data[parameter_name]),
        }

    def _expand_structural_violation(self, packet_name, specification, packet_data,
                                     boundary_offset=None):
        raw = specification.get("Constraint")
        if specification.get("Property") != "Value" or not isinstance(raw, list):
            return
        if raw[0] not in {
            "start", "multi_wildcard_valid", "single_wildcard_valid",
            "shared_filter_valid",
        }:
            return
        parameter = specification["ParameterName"]
        maximum = self._maximum_length_for(packet_name, parameter)
        separator = self._structural_pattern_for(
            packet_name, parameter, packet_data.get(parameter))
        if maximum is None or not isinstance(separator, str) or not separator:
            return
        offsets = self.UPPER_BOUNDARY_OFFSETS
        if boundary_offset is None:
            boundary_offset = random.choice(offsets)
        if boundary_offset not in offsets:
            raise ValueError("Unsupported boundary offset: {}".format(boundary_offset))
        # Preserve the selected structural violation while independently
        # exploring the upper neighborhood of the related length constraint.
        target_length = max(1, maximum - boundary_offset)
        value = str(packet_data.get(parameter, ""))
        if len(value) < target_length:
            value = self._string_with_length(target_length - len(value), separator) + value
        packet_data[parameter] = value[:target_length]

    def _stateful_clause_available(self, rule, specification):
        in_flight = set(self.phase_var.get("In_Flight_Packet_Identifiers", set()))
        if specification.get("Property") == "Status" and \
                specification.get("Constraint") == "NEW_UNUSED" and not in_flight:
            return False
        for precondition in rule.get("Pre-Condition", []):
            if precondition.get("Property") == "Status" and \
                    precondition.get("Constraint") == "RETRANSMISSION":
                history = self.phase_var.get("Packet_History", {}).get("PUBLISH", [])
                if not any(
                    self._encoded_integer(packet.get("Packet_Identifier")) in in_flight
                    for packet in history if isinstance(packet, dict)
                ):
                    return False
        return True

    def mutate_from_constraint(self, packet_name, test_case_template, constraint=None,
                               specification=None, boundary_offset=None):
        """Satisfy preconditions and violate one clause from a spec rule."""
        if constraint is None:
            available = [
                (rule, candidate)
                for rule in self.parameter_constraint[packet_name]
                for candidate in rule.get("Specification", [])
                if self._stateful_clause_available(rule, candidate)
            ]
            if not available:
                raise ConstraintStateUnavailable(
                    "No parameter constraint is applicable to the current protocol state")
            constraint, specification = random.choice(available)

        for precondition in constraint.get("Pre-Condition", []):
            self.replace_compliance_data_to_templeate(precondition, test_case_template)

        candidates = constraint.get("Specification", [])
        if not candidates:
            raise ValueError("Constraint has no Specification: {}".format(constraint))
        if specification is None:
            available = [
                candidate for candidate in candidates
                if self._stateful_clause_available(constraint, candidate)
            ]
            if not available:
                raise ConstraintStateUnavailable(
                    "Constraint requires packet history that is not currently available")
            selected = random.choice(available)
        else:
            selected = specification
            if not self._stateful_clause_available(constraint, selected):
                raise ConstraintStateUnavailable(
                    "Selected constraint requires packet history that is not currently available")
        declared_length = None
        if selected.get("Property") == "Length":
            parameter = selected["ParameterName"]
            test_case_template[parameter] = self._structural_pattern_for(
                packet_name, parameter, test_case_template.get(parameter))
        self.mutate_data_to_template(selected, test_case_template, packet_name=packet_name)
        if selected.get("Property") == "Length":
            operator, boundary = selected["Constraint"]
            if operator in {"<", "<="} and isinstance(boundary, int):
                maximum = boundary - 1 if operator == "<" else boundary
                offset = random.choice(self.UPPER_BOUNDARY_OFFSETS) \
                    if boundary_offset is None else boundary_offset
                if offset not in self.UPPER_BOUNDARY_OFFSETS:
                    raise ValueError("Unsupported boundary offset: {}".format(offset))
                declared_length = max(0, maximum - offset)
        self._expand_structural_violation(
            packet_name, selected, test_case_template,
            boundary_offset=boundary_offset)
        companion = self._apply_upper_boundary_companion(
            packet_name, selected, test_case_template,
            boundary_offset=boundary_offset)
        selected_value, _ = self.constraint_parameter_value(
            test_case_template, selected["ParameterName"])
        mutation = {
            "kind": "parameter_constraint",
            "packet": packet_name,
            "constraint": copy.deepcopy(selected),
            "value": copy.deepcopy(selected_value),
        }
        if declared_length is not None:
            mutation["declared_length"] = declared_length
        if companion is not None:
            mutation["companions"] = [companion]
        return mutation

    def check_constraint_value(self, constraint, packet_data):
        """
        Check if the given packet data satisfies the constraint specified in packet info.

        Args:
        - packet_info: Dictionary containing constraint information.
        - packet_data: Dictionary containing packet data to be checked.

        Returns:
        - True if the constraint is satisfied, False otherwise.
        """
        try:
            # Extract constraint details from packet_info
            parameter_name = constraint["ParameterName"]
            constraint_operator = constraint["Constraint"][0]
            constraint_value = constraint["Constraint"][1]

            # Extract value from packet_data based on parameter_name
            value = packet_data[parameter_name]

            # Check if the constraint is satisfied
            if constraint_operator == ">":
                return value > constraint_value
            elif constraint_operator == "<":
                return value < constraint_value
            elif constraint_operator == "=":
                return value == constraint_value
            elif constraint_operator == ">=":
                return value >= constraint_value
            elif constraint_operator == "<=":
                return value <= constraint_value
            else:
                # Unsupported operator
                return False
        except KeyError:
            # Missing keys in packet_info or packet_data
            return False

    def replace_compliance_data_to_templeate(self, constraint, packet_data):
        parameter_name = constraint["ParameterName"]
        if parameter_name == "ALL":
            if constraint.get("Property") == "Encoding":
                for name, current in list(packet_data.items()):
                    if isinstance(current, str):
                        packet_data[name] = self.generate_constraint_value(
                            "Encoding", constraint_value=constraint["Constraint"],
                            current_value=current, violate=False)
            return packet_data
        constraint_property = constraint["Property"]
        if constraint_property in {"Value", "Length", "Order"}:
            constraint_operator = constraint["Constraint"][0]
            constraint_value = constraint["Constraint"][1]
        elif constraint_property == "Status":
            constraint_value = constraint["Constraint"]
        elif constraint_property == "Encoding":
            constraint_value = constraint["Constraint"]
        elif constraint_property == "Relation" or constraint_property == "Length-Relation":
            constraint_operator = constraint["Constraint"][0]
            constraint_relation_parameter = constraint["Constraint"][1][0]
            constraint_relation_value = constraint["Constraint"][1][1]
        else:
            # Unsupported operator
            return None
        # except KeyError:
        #     # Missing keys in packet_info or packet_data
        #     return False

        storage_name = self._storage_parameter_name(parameter_name)
        current_value = packet_data.get(storage_name)
        if parameter_name in self.COLLECTION_ALIASES and constraint_property == "Length":
            packet_data[storage_name] = {}
            packet_data.pop(parameter_name, None)
            return packet_data
        if parameter_name == "Properties" and constraint_property == "Value":
            packet_data[storage_name] = {}
            packet_data.pop(parameter_name, None)
            return packet_data
        if parameter_name == "Properties" and constraint_property == "Length-Relation":
            packet_data[storage_name] = {}
            packet_data.pop(parameter_name, None)
            return packet_data
        if constraint_property in {"Value", "Length", "Order"}:
            value = self.generate_constraint_value(
                constraint_property, constraint_operator, constraint_value,
                current_value=current_value, violate=False,
                present=parameter_name in packet_data)
        elif constraint_property in {"Status", "Encoding"}:
            value = self.generate_constraint_value(
                constraint_property, constraint_value=constraint_value,
                current_value=current_value, violate=False,
                present=parameter_name in packet_data)
        elif constraint_property in {"Relation", "Length-Relation"}:
            relation_default = self._relation_value(
                constraint_relation_parameter, constraint_relation_value)
            if relation_default in [None, ""]:
                relation_default = 65535 if constraint_relation_value == "Maximum_Packet_Size" else 1
            value = self.generate_constraint_value(
                constraint_property, constraint_operator, relation_default,
                current_value=current_value, violate=False)
        else:
            raise ValueError("Unsupported constraint: {}".format(constraint))

        # Construct the packet data
        packet_data[storage_name] = value
        # packet_data = {parameter_name: value}
        return packet_data

    def mutate_data_to_template(self, constraint, packet_data, packet_name=None):
        parameter_name = constraint["ParameterName"]
        if parameter_name == "ALL":
            if constraint.get("Property") == "Encoding":
                candidates = sorted(
                    name for name, value in packet_data.items()
                    if isinstance(value, str)
                )
                if not candidates:
                    candidates = ["__encoding_violation__"]
                selected = random.choice(candidates)
                packet_data[selected] = self.generate_constraint_value(
                    "Encoding", constraint_value=constraint["Constraint"],
                    current_value=packet_data.get(selected, ""), violate=True)
            return packet_data
        constraint_property = constraint["Property"]
        if constraint_property in {"Value", "Length", "Order"}:
            constraint_operator = constraint["Constraint"][0]
            constraint_value = constraint["Constraint"][1]
        elif constraint_property == "Status":
            constraint_value = constraint["Constraint"]
        elif constraint_property == "Encoding":
            constraint_value = constraint["Constraint"]
        elif constraint_property == "Relation" or constraint_property == "Length-Relation":
            constraint_operator = constraint["Constraint"][0]
            constraint_relation_parameter = constraint["Constraint"][1][0]
            constraint_relation_value = constraint["Constraint"][1][1]
        else:
            # Unsupported operator
            return None

        storage_name = self._storage_parameter_name(parameter_name)
        current_value = packet_data.get(storage_name)
        if parameter_name == "Payload_Order" and constraint_property == "Order":
            order = list(self._normalize_constraint_scalar(constraint_value))
            present = ["ClientId"] if packet_data.get("ClientId") is not None else []
            if packet_data.get("WillFlag") in {1, "1"}:
                present.extend(["WillProperties", "WillTopic", "WillPayload"])
            if packet_data.get("UsernameFlag") in {1, "1"} and \
                    packet_data.get("Username") is not None:
                present.append("Username")
            if packet_data.get("PasswordFlag") in {1, "1"} and \
                    packet_data.get("Password") is not None:
                present.append("Password")
            if len(present) < 2:
                packet_data["UsernameFlag"] = 1
                packet_data["Username"] = packet_data.get("Username") or "user"
                present.append("Username")
            first, second = present[:2]
            first_index, second_index = order.index(first), order.index(second)
            order[first_index], order[second_index] = order[second_index], order[first_index]
            packet_data[storage_name] = order
            return packet_data
        if parameter_name == "Variable_Header_Order" and constraint_property == "Order":
            packet_data["Qos"] = max(1, self._encoded_integer(packet_data.get("Qos")) or 0)
            if packet_data.get("Packet_Identifier") is None:
                packet_data["Packet_Identifier"] = ["00", "01"]
            packet_data[storage_name] = self.generate_constraint_value(
                "Order", constraint_operator, constraint_value,
                current_value=current_value, violate=True)
            return packet_data
        if parameter_name == "Packet_Length" and constraint_property == "Relation":
            relation_value = self._relation_value(
                constraint_relation_parameter, constraint_relation_value)
            if relation_value in [None, ""]:
                relation_value = 65535
            packet_data["Property"] = self._oversized_property_collection(
                packet_name or self.current_packet_name, packet_data,
                int(relation_value) + 1)
            packet_data[parameter_name] = int(relation_value) + 1
            return packet_data
        if parameter_name == "Properties" and constraint_property == "Value":
            packet_data[storage_name] = self._nonempty_property_collection(
                packet_name or self.current_packet_name, packet_data)
            packet_data.pop(parameter_name, None)
            return packet_data
        if parameter_name == "Properties" and constraint_property == "Length-Relation":
            relation_default = 65535 if constraint_relation_value == "Maximum_Packet_Size" else 1
            packet_data[storage_name] = self._oversized_property_collection(
                packet_name or self.current_packet_name, packet_data, relation_default)
            packet_data.pop(parameter_name, None)
            return packet_data
        if constraint_property in {"Value", "Length", "Order"}:
            value = self.generate_constraint_value(
                constraint_property, constraint_operator, constraint_value,
                current_value=current_value, violate=True,
                present=parameter_name in packet_data)
        elif constraint_property in {"Status", "Encoding"}:
            value = self.generate_constraint_value(
                constraint_property, constraint_value=constraint_value,
                current_value=current_value, violate=True,
                present=parameter_name in packet_data)
        elif constraint_property in {"Relation", "Length-Relation"}:
            relation_default = self._relation_value(
                constraint_relation_parameter, constraint_relation_value)
            if relation_default in [None, ""]:
                relation_default = 65535 if constraint_relation_value == "Maximum_Packet_Size" else 1
            value = self.generate_constraint_value(
                constraint_property, constraint_operator, relation_default,
                current_value=current_value, violate=True)
        else:
            raise ValueError("Unsupported constraint: {}".format(constraint))

        # Construct the packet data
        packet_data[storage_name] = value
        # packet_data = {parameter_name: value}
        return packet_data

    def generate_property_value(self, property_name):
        # 生成属性值
        if property_name in ["Payload_Format_Indicator"]:
            property_value = self.generate_binary_payload(1)
        elif property_name in ["Message_Expiry_Interval", "Session_Expiry_Interval", "Will_Delay_Interval"]:
            property_value = self.generate_binary_payload(4)
        elif property_name in ["Server_Keep_Alive", "Topic_Alias_Maximum", "Topic_Alias"]:
            property_value = self.generate_binary_payload(2)
        elif property_name in ["Receive_Maximum"]:
            property_value = self.generate_binary_payload(2, 8, 1)
        elif property_name in ["Maximum_Packet_Size"]:
            property_value = self.generate_binary_payload(4, 8, 1)
        elif property_name in ["Request_Response_Information", "Request_Problem_Information"]:
            property_value = self.generate_binary_payload(1, 8, 1)
        elif property_name in ["Retain_Available", "Maximum_QoS", "Wildcard_Subscription_Available",
                               "Subscription_Identifier_Available", "Shared_Subscription_Available"]:
            property_value = self.generate_binary_payload(1, 1)
        elif property_name in ["Will_Delay_Interval"]:
            property_value = self.generate_binary_payload(4)
        elif property_name in ["Subscription_Identifier"]:
            property_value = random.choice([0, 1])
        elif property_name in ["Content_Type", "Response_Topic", "Assigned_Client_Identifier", "Authentication_Method",
                               "Authentication_Data", "Response_Information", "Server_Reference", "Reason_String", "Correlation_Data"]:
            property_value = self.generate_string("=", random.randint(1, 30))
        elif property_name in ["User_Property"]:
            property_value = {''.join(random.choices(string.ascii_letters+string.whitespace+string.digits+string.punctuation, k=self.generate_random_num())):
                                ''.join(random.choices(string.ascii_letters+string.whitespace+string.digits+string.punctuation, k=self.generate_random_num()))
                                for _ in range(self.generate_random_num())}
        return property_value

    def mutate_by_add_fields(self, packet_data):
        # 从Properties中随机选择若干个packet_data中没有的property，将其添加到packet_data中
        ps = random.choices(tuple(self.PROPERTY_NAMES), k=random.randint(1, 20))
        # 根据packet_data判断是不是CONNECT
        if "UsernameFlag" in packet_data:
            s = random.choice(["Property", "WillProperty"])
        else:
            s = "Property"

        for p in ps:
            # packet_data[p] = self.generate_property_value(p)
            packet_data[s][p] = "gen_by_generator"
        return packet_data


class Response_Parser(Parameter_Operator):
    @staticmethod
    def parse_ack_packet(constraint, response_hex_str):
        """
        parse_result = decode_mqtt_packet(hex_str)
        """
        # 评估返回的数据包类型
        pkt_type = {
            "AUTH": 240,
            "CONNACK": 32,
            "PINGRESP": 208,
            "PUBACK": 64,
            "PUBCOMP": 112,
            "PUBREC": 80,
            "DISCONNECT": 224
        }

        # property的编号
        property_num = {
            "Payload_Format_Indicator": 1,
            "Message_Expiry_Interval": 2,
            "Content_Type": 3,
            "Response_Topic": 8,
            "Correlation_Data": 9,
            "Subscription_Identifier": 11,
            "Session_Expiry_Interval": 17,
            "Assigned_Client_Identifier": 18,
            "Server_Keepalive": 19,
            "Authentication_Method": 21,
            "Authentication_Data": 22,
            "Request_Problem_Information": 23,
            # "WillDelayInterval": 24,
            "Request_Response_Information": 25,
            "Response_Information": 26,
            "Server_Reference": 28,
            "Reason_String": 31,
            "Receive_Maximum": 33,
            "Topic_Alias_Maximum": 34,
            "Topic_Alias": 35,
            "Maximum_QoS": 36,
            "Retain_Available": 37,
            "User_Property": 38,
            "Maximum_Packet_Size": 39,
            "Wildcard_Subscription_Available": 40,
            "Subscription_Identifier_Available": 41
            # "SharedSubscriptionAvailable": 42
        }

        # packet_idntifier

        parse_result = decode_mqtt_packet(response_hex_str)
        return parse_result

    @staticmethod
    def parse_local_packet():
        """
        parse_result = decode_mqtt_packet(hex_str)
        """
        # 打开文件
        with open("puback_pkt.txt", "r") as file:
            # 初始化一个空列表，用于存储提取出的 payload
            payloads = []

            # 逐行读取文件内容
            for line in file:
                # 检查当前行是否包含 "Sending payload:"，如果是则提取 payload 并添加到列表中
                if "Sending payload:" in line:
                    # 使用字符串切片提取 payload，并去除首尾的空白字符
                    payload = line.split("Sending payload:")[1].strip()
                    # 将提取出的 payload 添加到列表中
                    payloads.append(payload)
                    print(f"===={payload}====")

        for payload in payloads:
            # 使用 decode_mqtt_packet 函数解析 payload
            parse_result = decode_mqtt_packet(payload)
            if parse_result == -1:
                print("json.decoder.JSONDecodeError:")
                continue
            # 输出解析结果
            print(parse_result)

        # parse_result = decode_mqtt_packet(response_hex_str)
        # return parse_result

    @staticmethod
    def parse_constraint():
        """
        b代表数据包类型：240AUTH

        """
        pass


if __name__== "__main__":
    # test
    # Response_Parser.parse_local_packet()
    # config = {
    #     "parameter_constraints_json_path": "/home/wpczoe/Project/Fuzzing_IoT_Protocol_Broker/parameter_constraint.json"
    # }
    # p0 = Parameter_Operator(config)
    # print("statr")
    # p0.test_constraint_mutate()
    p= Parameter_Operator({"parameter_constraints_json_path": "/home/wpczoe/Project/Fuzzing_IoT_Protocol_Broker/parameter_constraint.json"})
    p.print_constraint_info()
