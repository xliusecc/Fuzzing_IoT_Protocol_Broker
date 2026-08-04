import base64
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

    def mutate_data_to_template(self, constraint, packet_data):
        parameter_name = constraint["ParameterName"]
        constraint_property = constraint["Property"]
        if constraint_property == "Value" or constraint_property == "Length":
            constraint_operator = constraint["Constraint"][0]
            constraint_value = constraint["Constraint"][1]
        elif constraint_property == "Status":
            constraint_value = constraint["Constraint"]
        elif constraint_property == "Encoding":
            constraint_value = constraint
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

    def mutate_value_constraint(self, constraint_operator, constraint_value):
        # if constraint_value == "Null":
        #     self.generate_string()
        # Generate packet data satisfying the constraint
        if self.is_hex_string(constraint_value):
            constraint_value = self.process_hex_and_list(constraint_value)
        if constraint_operator == ">":
            value = constraint_value - 1  # Ensure value is greater than constraint
        elif constraint_operator == "<":
            value = constraint_value + 1  # Ensure value is less than constraint
        elif constraint_operator == "=":
            # 判断是否为int类型或str类型，根据类型生成数据
            if isinstance(constraint_value, int):
                value = constraint_value + 1  # Ensure value is not equal to constraint
            elif isinstance(constraint_value, list):
                if all(isinstance(v, int) for v in constraint_value):
                    value = max(constraint_value) + 1
                else:
                    value = "invalid_value"
            elif isinstance(constraint_value, str):
                value = constraint_value + self.generate_string("=", random.randint(1, 10))  # Ensure value is not equal to constraint
        elif constraint_operator == ">=":
            value = constraint_value - 1  # Ensure value is equal to or greater than constraint
        elif constraint_operator == "<=":
            value = constraint_value + 1  # Ensure value is equal to or less than constraint
        elif constraint_operator == "!=":
            if constraint_value == "Null":
                value = None
            else:
                value = constraint_value  # Use the exact constraint value
        elif constraint_operator == "in":
            if isinstance(constraint_value, str):
                value = self.generate_string("=", 4, not_used_charater=constraint_value)
            elif isinstance(constraint_value, list) and all(isinstance(v, int) for v in constraint_value):
                value = max(constraint_value) + 1
            else:
                value = "invalid_value"
        elif constraint_operator == "not contains_any":
            value = f"invalid{constraint_value[0]}topic"
        elif constraint_operator == "contains_any":
            value = "validtopic"
        elif constraint_operator == "start":
            value = "invalid_prefix"
        elif constraint_operator == "multi_wildcard_valid":
            value = "a/#/b"
        elif constraint_operator == "single_wildcard_valid":
            value = "a+b"
        elif constraint_operator == "shared_filter_valid":
            value = "$share//topic"
        else:
            exit(f"mutate_value_constraint error: {constraint_operator}")
        return value

    def replace_value_constraint(self, constraint_operator, constraint_value):
        tmp_hex_flag = False
        # if constraint_value == "Null":
        #     self.generate_string()
        # Generate packet data satisfying the constraint
        if self.is_hex_string(constraint_value):
            value = self.process_hex_and_list(constraint_value)
        # if value is None:
        #     pass
        # else:
            constraint_value = value
            tmp_hex_flag = True
        # if isinstance(constraint_value, str) and constraint_value.startswith("0x") and len(constraint_value) < 4:
        #     value = int(constraint_value, 16)
        #     tmp_hex_flag = True
        if constraint_operator == ">":
            value = constraint_value + 1  # Ensure value is greater than constraint
        elif constraint_operator == "<":
            value = constraint_value - 1  # Ensure value is less than constraint
        elif constraint_operator == "=":
            if isinstance(constraint_value, list):
                value = constraint_value[0]
            else:
                value = constraint_value  # Use the exact constraint value
        elif constraint_operator == ">=":
            value = constraint_value  # Ensure value is equal to or greater than constraint
        elif constraint_operator == "<=":
            value = constraint_value  # Ensure value is equal to or less than constraint
        elif constraint_operator == "!=":
            # 判断是否为int类型或str类型，根据类型生成数据
            if isinstance(constraint_value, int):
                value = constraint_value + 1  # Ensure value is not equal to constraint
            elif isinstance(constraint_value, str):
                value = constraint_value + self.generate_string("=", random.randint(1,
                                                                                    10))  # Ensure value is not equal to constraint
        # elif constraint_operator == "WC":
        #     value = constraint_value + self.generate_string("=", random.randint(1, 10))  # Ensure value contains the wildcard character
        # elif constraint_operator == "!WC":
        #     value = packet_data[constraint] + self.generate_string("=", random.randint(1, 10))  # Ensure value does not contain the wildcard character
        elif constraint_operator == "start":
            value = constraint_value + self.generate_string("=", random.randint(0,
                                                                                10))  # Ensure value starts with the given string
        elif constraint_operator == "in":
            if isinstance(constraint_value, list):
                value = random.choice(constraint_value)
            else:
                value = self.generate_string("=", random.randint(1, 10),
                                             character=constraint_value)  # Ensure value is in the given character set
        elif constraint_operator == "not in":
            value = self.generate_string("=", random.randint(1, 10),
                                         not_used_charater=constraint_value)  # Ensure value is not in the given character set
        elif constraint_operator == "contains_any":
            value = f"topic{constraint_value[0]}"
        elif constraint_operator == "not contains_any":
            value = "valid/topic"
        elif constraint_operator == "multi_wildcard_valid":
            value = "sport/#"
        elif constraint_operator == "single_wildcard_valid":
            value = "sport/+/score"
        elif constraint_operator == "shared_filter_valid":
            value = "$share/group/topic"
        else:
            exit(f"replace_value_constraint error: {constraint_operator}")
        if tmp_hex_flag:
            value = str(value)

        return value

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
        if parameter_name == "Maximum_Packet_Size":
            return 65535
        if parameter_name in ["Receive_Maximum"]:
            return 1
        return self.generate_random_num()

    def _get_phase_parameter_value(self, packet_name, parameter_name):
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
        # parameter_name = constraint["ParameterName"]
        # constraint_property = constraint["Property"]
        # if constraint_property == "Value" or constraint_property == "Length":
        #     constraint_operator = constraint["Constraint"][0]
        #     constraint_value = constraint["Constraint"][1]
        # elif constraint_property == "Status":
        #     constraint_value = constraint
        # elif constraint_property == "Encoding":
        #     constraint_value = constraint
        # elif constraint_property == "Length-Relation":
        #     constraint_operator = constraint["Constraint"][0]
        #     constraint_relation_packetname = constraint["Constraint"][1]
        #     constraint_relation_parametername = constraint["Constraint"][2]
        # elif constraint_property == "Relation":
        #     constraint_operator = constraint["Constraint"][0]
        #     constraint_relation_packetname = constraint["Constraint"][1][0]
        #     constraint_relation_parametername = constraint["Constraint"][1][1]
        # else:
        #     # Unsupported operator
        #     return None

        constraint_parameter = constraint_dict["PacketInfo"]["ParameterName"]
        if constraint_parameter in ["FixedHeader", "Reserved_Bits"]:
            return 1
        if constraint_parameter == "ALL":
            return 0
        constraint_property = constraint_dict["PacketInfo"]["Property"]
        # if constraint_property in ["Value", "Relation", "Length-Relation", "Length"]:
        #     constraint_operator = constraint_dict["PacketInfo"]["Constraint"][0]
        #     if len(constraint_dict["PacketInfo"]["Constraint"]) == 2:
        #         if constraint_property == "Length-Relation":
        #             constraint_relation_packetname = constraint_dict["Constraint"][1]
        #             constraint_relation_parametername = constraint_dict["Constraint"][2]
        #             constraint_value = self.phase_var["Pkt_Parameter_Dict"][constraint_relation_packetname][constraint_relation_parametername]
        #         else:
        #             constraint_value = constraint_dict["PacketInfo"]["Constraint"][1]
        #     elif len(constraint_dict["PacketInfo"]["Constraint"]) == 3:
        #         constraint_relation_packetname = constraint_dict["PacketInfo"]["Constraint"][1]
        #         constraint_relation_parametername = constraint_dict["PacketInfo"]["Constraint"][2]
        #         constraint_value = self.phase_var["Pkt_Parameter_Dict"][constraint_relation_packetname][constraint_relation_parametername]
        # elif constraint_property == "Status":
        #     constraint_value = constraint_dict["PacketInfo"]["Constraint"]
        # else:
        #     exit(f"replace_compliance_data_to_templeate error:\n {constraint_dict}")


        if constraint_property == "Value":
            constraint_operator, constraint_value = self.gain_constraint_var(constraint_dict)
            value = self.replace_value_constraint(constraint_operator, constraint_value)
        elif constraint_property == "Length":
            constraint_operator, constraint_value = self.gain_constraint_var(constraint_dict)
            # Generate packet data satisfying the constraint
            value = self.generate_string(constraint_operator, constraint_value)

        elif constraint_property == "Status":
            constraint_value = self.gain_constraint_var(constraint_dict)
            # Generate packet data satisfying the constraint
            if constraint_value == "SET":
                # value = "SET"
                if constraint_parameter in packet_data and packet_data[constraint_parameter] not in [None, ""]:
                    value = packet_data[constraint_parameter]
                else:
                    value = self.generate_random_num()
            elif constraint_value == "UNSET":
                value = None
            elif constraint_value == "ERROR":
                mutator = Mutation_Operator()
                value = mutator.radamsa_fuzz(str(packet_data.get(constraint_parameter, "")))
            elif constraint_value == "Unacknowledged":
                value = self.phase_var.get("Packet_Identifier") or self._default_relation_value(
                    constraint_dict["PacketInfo"]["PacketName"], constraint_parameter)
            elif constraint_value == "NEW_UNUSED":
                value = self.generate_random_num()
            else:
                # Unsupported operator
                exit(f"replace_compliance_data_to_templeate error in Status:\n {constraint_dict}")
        elif constraint_property == "Encoding":
            # constraint_value = self.gain_constraint_var(constraint_dict)
            # Generate packet data satisfying the constraint
            # value = self.radamsa_fuzz(packet_data[constraint_parameter])
            # pass
            value = packet_data[constraint_parameter]
        elif constraint_property == "Relation":
            constraint_operator, constraint_value, constraint_relation_packetname, constraint_relation_parametername = self.gain_constraint_var(constraint_dict)
            # for debug
            # if constraint_relation_packetname == "PUBCOMP":
            #     print("debug")
            # Generate packet data satisfying the constraint
            # value = self.generate_string(constraint_operator, len(packet_data[constraint_relation_parameter]))
            value = self._get_phase_parameter_value(constraint_relation_packetname, constraint_relation_parametername)
            # Equality relations should copy structured values such as the
            # two-byte Packet Identifier byte list exactly.
            if constraint_operator != "=":
                value = self.replace_value_constraint(constraint_operator, value)
        elif constraint_property == "Length-Relation":
            constraint_operator, constraint_value, constraint_relation_packetname, constraint_relation_parametername = self.gain_constraint_var(constraint_dict)
            value = self._get_phase_parameter_value(constraint_relation_packetname, constraint_relation_parametername)
            value = self.generate_string(constraint_operator, value)

        packet_data.update({constraint_parameter: value})

    def mutate_data_to_template(self, constraint_dict, packet_data):
        # parameter_name = constraint["ParameterName"]
        # constraint_property = constraint["Property"]
        # if constraint_property == "Value" or constraint_property == "Length":
        #     constraint_operator = constraint["Constraint"][0]
        #     constraint_value = constraint["Constraint"][1]
        # elif constraint_property == "Status":
        #     constraint_value = constraint
        # elif constraint_property == "Encoding":
        #     constraint_value = constraint
        # elif constraint_property == "Relation":
        #     constraint_operator = constraint["Constraint"][0]
        #     constraint_relation_parameter = constraint["Constraint"][1][0]
        #     constraint_relation_value = constraint["Constraint"][1][1]
        # else:
        #     # Unsupported operator
        #     return None

        constraint_parameter = constraint_dict["PacketInfo"]["ParameterName"]
        if constraint_parameter in ["FixedHeader", "Reserved_Bits"]:
            return 1
        if constraint_parameter == "ALL":
            return 0
        constraint_property = constraint_dict["PacketInfo"]["Property"]
        # if constraint_property in ["Value", "Relation", "Length-Relation"]:
        #     constraint_operator = constraint_dict["PacketInfo"]["Constraint"][0]
        #     if len(constraint_dict["PacketInfo"]["Constraint"]) == 2:
        #         if constraint_property == "Length-Relation":
        #             constraint_relation_packetname = constraint_dict["Constraint"][1]
        #             constraint_relation_parametername = constraint_dict["Constraint"][2]
        #             constraint_value = self.phase_var["Pkt_Parameter_Dict"][constraint_relation_packetname][constraint_relation_parametername]
        #         else:
        #             constraint_value = constraint_dict["PacketInfo"]["Constraint"][1]
        #     elif len(constraint_dict["PacketInfo"]["Constraint"]) == 3:
        #         constraint_relation_packetname = constraint_dict["PacketInfo"]["Constraint"][1]
        #         constraint_relation_parametername = constraint_dict["PacketInfo"]["Constraint"][2]
        #         constraint_value = self.phase_var["Pkt_Parameter_Dict"][constraint_relation_packetname][constraint_relation_parametername]
        # elif constraint_property == "Status":
        #     constraint_value = constraint_dict["PacketInfo"]["Constraint"]
        # else:
        #     exit(f"mutate_data_to_template constraint var error:\n {constraint_dict}")

        if constraint_property == "Value":
            constraint_operator, constraint_value = self.gain_constraint_var(constraint_dict)
            value = self.mutate_value_constraint(constraint_operator, constraint_value)
        elif constraint_property == "Length":
            constraint_operator, constraint_value = self.gain_constraint_var(constraint_dict)
            # Generate packet data satisfying the constraint
            value = self.generate_string(constraint_operator, constraint_value, is_mutate=True)
        elif constraint_property == "Status":
            constraint_value = self.gain_constraint_var(constraint_dict)
            # Generate packet data satisfying the constraint
            if constraint_value == "SET":
                value = None
            elif constraint_value == "UNSET":
                value = self.generate_string("=", random.randint(1, 10))
            elif constraint_value == "ERROR":
                value = self.radamsa_fuzz(str(packet_data.get(constraint_parameter, "")))
            elif constraint_value == "NEW_UNUSED":
                value = 0
            elif constraint_value == "Unacknowledged":
                value = self.generate_binary_payload(2)
            else:
                exit(f"mutate_data_to_template constraint_property== \"Status\" error:\n {constraint_dict}")
        elif constraint_property == "Encoding":
            # Generate packet data satisfying the constraint
            value = self.radamsa_fuzz(str(packet_data.get(constraint_parameter, "")))
        elif constraint_property == "Relation":
            constraint_operator, constraint_value, constraint_relation_packetname, constraint_relation_parametername = self.gain_constraint_var(constraint_dict)
            # Generate packet data satisfying the constraint
            # value = self.generate_string(constraint_operator, len(packet_data[constraint_relation_parameter]))
            value = self._get_phase_parameter_value(constraint_relation_packetname, constraint_relation_parametername)
            value = self.mutate_value_constraint(constraint_operator, value)
        elif constraint_property == "Length-Relation":
            constraint_operator, constraint_value, constraint_relation_packetname, constraint_relation_parametername = self.gain_constraint_var(constraint_dict)
            value = self._get_phase_parameter_value(constraint_relation_packetname, constraint_relation_parametername)
            value = self.generate_string(constraint_operator, value, is_mutate=True)

        packet_data.update({constraint_parameter: value})
        return 0


class Parameter_Operator(Mutation_Operator):
    def __init__(self, config):
        super().__init__()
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
            for spec in constraint["Parameter"]:
                try:
                    packet_name = spec["Specification"][0]["PacketName"]
                except Exception:
                    # 打印constraint和报错信息
                    print(constraint)
                    print(spec)
                    exit()
                if packet_name == "ALL":
                    for pkt_name in self.parameter_constraint.keys():
                        self.parameter_constraint[pkt_name].append(spec)
                else:
                    self.parameter_constraint[packet_name].append(spec)

    def test_constraint_mutate(self):
        i = 0
        for pkt_name, pkt_cons in self.parameter_constraint.items():
            for constraint in pkt_cons:
                print(constraint)
                print(i)
                i += 1
                self.mutate_from_constraint(pkt_name, constraint)

    def mutate_from_constraint(self, packet_name, test_case_template):
        constraint = random.choice(self.parameter_constraint[packet_name])
        # TODO: 跑完复现实验记得删掉！！！！！！！！
        # [{'Constraint': ['<=', 65535], 'PacketName': 'SUBSCRIBE', 'ParameterName': 'Topic', 'Property': 'Length'}]
        if packet_name == "SUBSCRIBE" and any(
                spec.get("Constraint") == ['<=', 65535]
                for spec in constraint.get("Specification", [])
        ):
            # Historical CVE reproduction logging is optional; plain
            # constraint mutation must not require fuzzer runtime state.
            if hasattr(self, "Fuzzing_Var") and hasattr(self, "current_seed_template"):
                with open("./cve_re.log", "a") as c:
                    c.write(
                        f"cve_num: CVE-2019-11779\ntrigger_seconds: {self.Fuzzing_Var.get_fuzzing_during_time()}\nseed: {self.current_seed_template} \n")

        Pre_Conditions = constraint.get("Pre-Condition", [])
        Specification = constraint.get("Specification", [])
        if len(Pre_Conditions) != 0:
            # 解析约束中的前置条件
            for pre_c in Pre_Conditions:
                # property = Pre_Conditions["Property"]
                self.replace_compliance_data_to_templeate(pre_c, test_case_template)
        # else:
        for spec in Specification:
            self.mutate_data_to_template(spec, test_case_template)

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
            return packet_data
        constraint_property = constraint["Property"]
        if constraint_property == "Value" or constraint_property == "Length":
            constraint_operator = constraint["Constraint"][0]
            constraint_value = constraint["Constraint"][1]
        elif constraint_property == "Status":
            constraint_value = constraint["Constraint"]
        elif constraint_property == "Encoding":
            constraint_value = constraint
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

        if constraint_property == "Value":
            value = self.replace_value_constraint(constraint_operator, constraint_value)
        elif constraint_property == "Length":
            # Generate packet data satisfying the constraint
            value = self.generate_string(constraint_operator, constraint_value)

        elif constraint_property == "Status":
            # Generate packet data satisfying the constraint
            # if constraint_value == "SET":
            #     value = "SET"
            if constraint_value == "SET":
                if parameter_name in packet_data and packet_data[parameter_name] not in [None, ""]:
                    value = packet_data[parameter_name]
                else:
                    value = self.generate_random_num()
            elif constraint_value == "UNSET":
                value = None
            elif constraint_value == "ERROR":
                value = self.radamsa_fuzz(str(packet_data.get(parameter_name, "")))
            elif constraint_value == "NEW_UNUSED":
                value = self.generate_random_num()
            else:
                # Unsupported operator
                return None
        elif constraint_property == "Encoding":
            # Generate packet data satisfying the constraint
            value = self.radamsa_fuzz(str(packet_data.get(parameter_name, "")))
        # elif constraint_property == "Length-Relation":
        #     # Generate packet data satisfying the constraint
        #     value = self.generate_string(constraint_operator, len(packet_data[constraint_relation_parameter]))
        #     if constraint_operator == "=":
        #         value = constraint_relation_parameter
        else:
            # Unsupported operator
            return None

        # Construct the packet data
        packet_data[parameter_name] = value
        # packet_data = {parameter_name: value}
        return packet_data

    def mutate_data_to_template(self, constraint, packet_data):
        parameter_name = constraint["ParameterName"]
        if parameter_name == "ALL":
            return packet_data
        constraint_property = constraint["Property"]
        radamsa_mutator = Mutation_Operator()
        if constraint_property == "Value" or constraint_property == "Length":
            constraint_operator = constraint["Constraint"][0]
            constraint_value = constraint["Constraint"][1]
        elif constraint_property == "Status":
            constraint_value = constraint["Constraint"]
        elif constraint_property == "Encoding":
            constraint_value = constraint
        elif constraint_property == "Relation":
            constraint_operator = constraint["Constraint"][0]
            constraint_relation_parameter = constraint["Constraint"][1][0]
            constraint_relation_value = constraint["Constraint"][1][1]
        else:
            # Unsupported operator
            return None

        if constraint_property == "Value":
            value = self.mutate_value_constraint(constraint_operator, constraint_value)
        elif constraint_property == "Length":
            # Generate packet data satisfying the constraint
            current_value = packet_data.get(parameter_name, "")
            if current_value and (len(str(current_value)) < 2) and (random.random() < 0.5):
                value = self.generate_string(constraint_operator, constraint_value, character=str(current_value), is_mutate=True)
            else:
                value = self.generate_string(constraint_operator, constraint_value, is_mutate=True)
        elif constraint_property == "Status":
            # Generate packet data satisfying the constraint
            if constraint_value == "SET":
                value = None
            elif constraint_value == "UNSET":
                value = self.generate_string("=", random.randint(1, 10))
            elif constraint_value == "ERROR":
                value = radamsa_mutator.radamsa_fuzz(str(packet_data.get(parameter_name, "")))
            elif constraint_value == "NEW_UNUSED":
                value = 0
            else:
                # Unsupported operator
                return None
        elif constraint_property == "Encoding":
            # Generate packet data satisfying the constraint
            value = radamsa_mutator.radamsa_fuzz(str(packet_data.get(parameter_name, "")))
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

        # Construct the packet data
        packet_data[parameter_name] = value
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
        elif property_name in ["Retain_Available", "Maximum_Qos", "Wildcard_Subscription_Available",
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
        # Property字段列表
        Properties = [
            "Payload_Format_Indicator", "Message_Expiry_Interval", "Content_Type", "Response_Topic", "Correlation_Data",
            "Subscription_Identifier", "Session_Expiry_Interval", "Assigned_Client_Identifier", "Server_Keep_Alive",
            "Authentication_Method", "Authentication_Data", "Request_Problem_Information", "Request_Response_Information",
            "Response_Information", "Server_Reference", "Reason_String", "Receive_Maximum", "Topic_Alias_Maximum",
            "Topic_Alias", "Maximum_QoS", "Retain_Available", "User_Property", "Maximum_Packet_Size",
            "Wildcard_Subscription_Available", "Subscription_Identifier_Available"
        ]
        # 从Properties中随机选择若干个packet_data中没有的property，将其添加到packet_data中
        ps = random.choices(Properties, k=random.randint(1, 20))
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
