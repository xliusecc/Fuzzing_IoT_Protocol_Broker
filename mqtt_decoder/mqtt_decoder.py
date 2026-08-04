from mqtt_decoder.parse_initializer import ParseInitializer
try:
    from func_timeout import func_set_timeout, FunctionTimedOut
except ModuleNotFoundError:  # Offline/unit-test fallback; real fuzzing can install requirements.txt.
    import functools
    import signal

    class FunctionTimedOut(TimeoutError):
        pass

    def func_set_timeout(_seconds):
        def decorator(func):
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                def _raise_timeout(signum, frame):
                    raise FunctionTimedOut(f"{func.__name__} timed out after {_seconds}s")

                old_handler = signal.getsignal(signal.SIGALRM)
                signal.signal(signal.SIGALRM, _raise_timeout)
                signal.setitimer(signal.ITIMER_REAL, float(_seconds))
                try:
                    return func(*args, **kwargs)
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                    signal.signal(signal.SIGALRM, old_handler)
            return wrapper
        return decorator
import json


def load_config(config_path='./config.json'):
    with open(config_path) as f:
        config = json.load(f)
    return config


class MQTT_Decoder:
    def __init__(self, sending_pkt_name, sending_pkt,  payload, protocol_version = 0, phase_var = None):
        self.phase_var = phase_var
        self.protocol_version = protocol_version
        # self.protocol_version = 5
        self.network_response_log = {}
        self.payload = payload
        self.parser_initalizer = None
        self.sending_pkt_name = sending_pkt_name
        self.sending_pkt_hex = sending_pkt

        self.parse_error_flag = False
        self.compare_error_flag = False
        self.compare_fail_flag = False

    def save_error_response_pair_to_local(self):
        config = load_config()
        with open(config["error_response_log"], "a") as file:
            file.write(f"{self.sending_pkt_name}\n sending pkt : {self.sending_pkt_hex}\nresponse pkt : {self.payload}\n\n")

    # Determine what version of the protocol is being used
    def determine_protocol_version(self, packet):
        if len(packet) == 0:
            return

        for version in range(3, 6):
            try:
                index = 0
                while index < len(packet):
                    try:
                        parser = ParseInitializer(packet[index:], version)
                        index += 2 * (parser.parser.remainingLengthToInteger()) + 2 + len(parser.parser.remaining_length)

                    # If the parser throws a ValueError, chances are that the payload
                    # is malformed. In that case, we skip the current byte and hope for
                    # the best.
                    except ValueError:
                        index += 2
                return version
            except KeyError:
                continue

    def hex_to_string(self, hex_str):
        # 将十六进制字符串转换为字节数组
        bytes_object = bytes.fromhex(hex_str)
        # 将字节数组转换为字符串
        string = bytes_object.decode("utf-8")
        return string

    def process_hex_and_list(self, constraint_value):
        # 处理json中的16进制数
        if isinstance(constraint_value, str) and len(constraint_value) < 5:
            value = int(constraint_value, 16)
            constraint_value = value
        elif isinstance(constraint_value, list):
            if len(constraint_value) == 1:
                constraint_value = self.hex_to_string(constraint_value[0])
            else:
                pass
                # exit(
                #     f"error in mqtt_decoder.compare_packet_with_constraint: len of list > 1. constraint_value = {constraint_value}")

        return constraint_value

    def default_missing_relation_value(self, packet_name, parameter_name):
        """Fail-soft value when historical context is unavailable."""
        self.compare_fail_flag = True
        if parameter_name == "Packet_Identifier":
            return ["00", "00"]
        if parameter_name in ["Topic_Alias_Maximum", "Maximum_Qos", "Maximum_QoS", "Receive_Maximum"]:
            return 0
        if parameter_name == "Maximum_Packet_Size":
            return 65535
        return 0
    # Handle the network response -- log the request if
    # the response was unique.
    # A response is unique if its G field has never been seen before.
    # def handle_network_response(self):
    #     if len(self.payload) == 0:
    #         return
    #
    #     if self.protocol_version == 0:
    #         self.protocol_version = self.determine_protocol_version(self.payload.hex())
    #
    #     index = 0
    #     while index < len(self.payload.hex()):
    #         try:
    #             self.parser = ParseInitializer(self.payload.hex()[index:], self.protocol_version)
    #
    #             # # Log G fields
    #             # G_fields = str(parser.parser.G_fields)
    #             # # G_fields = str(parser.parser.G_fields) + str(parser.parser.H_fields)
    #             # if G_fields not in self.network_response_log.keys():
    #             #     self.network_response_log[G_fields] = self.payload
    #             #     # pv.normal_print("Found new network response (%d found)" % len(g.network_response_log.keys()))
    #             #
    #             # index += 2 * (parser.parser.remainingLengthToInteger()) + 2 + len(parser.parser.remaining_length)
    #
    #         # If the parser throws a ValueError, chances are that the payload
    #         # is malformed. In that case, we skip the current byte and hope for
    #         # the best.
    #         except ValueError:
    #             index += 2

    @func_set_timeout(0.3)
    def handle_network_response(self):
        if len(self.payload) == 0:
            return -1

        if self.payload == str(b''):
            return -1

        if self.protocol_version == 0:
            self.protocol_version = self.determine_protocol_version(self.payload)

        index = 0
        while index < len(self.payload):
            try:
                self.parser_initalizer = ParseInitializer(self.payload[index:], self.protocol_version)

                # # Log G fields
                # G_fields = str(parser.parser.G_fields)
                # # G_fields = str(parser.parser.G_fields) + str(parser.parser.H_fields)
                # if G_fields not in self.network_response_log.keys():
                #     self.network_response_log[G_fields] = self.payload
                #     # pv.normal_print("Found new network response (%d found)" % len(g.network_response_log.keys()))
                #
                index += 2 * (self.parser_initalizer.parser.remainingLengthToInteger()) + 2 + len(self.parser_initalizer.parser.remaining_length)

            # If the parser throws a ValueError, chances are that the payload
            # is malformed. In that case, we skip the current byte and hope for
            # the best.
            except ValueError:
                index += 2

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
                        constraint_value = self.phase_var["Pkt_Parameter_Dict"][constraint_relation_packetname][
                            constraint_relation_parametername]
                    except:
                        alt_name = "Maximum_QoS" if constraint_relation_parametername == "Maximum_Qos" else \
                            ("Maximum_Qos" if constraint_relation_parametername == "Maximum_QoS" else None)
                        if alt_name:
                            try:
                                constraint_value = self.phase_var["Pkt_Parameter_Dict"][constraint_relation_packetname][alt_name]
                            except Exception:
                                constraint_value = self.default_missing_relation_value(
                                    constraint_relation_packetname, constraint_relation_parametername)
                        else:
                            constraint_value = self.default_missing_relation_value(
                                constraint_relation_packetname, constraint_relation_parametername)

                    if constraint_relation_parametername == "Packet_Identifier" and isinstance(constraint_value, str):
                        constraint_value = [constraint_value[0:2], constraint_value[2:4]]

                    return constraint_operator, constraint_value, constraint_relation_packetname, constraint_relation_parametername
                else:
                    constraint_value = constraint_dict["PacketInfo"]["Constraint"][1]

                    return constraint_operator, constraint_value
            elif len(constraint_dict["PacketInfo"]["Constraint"]) == 3:
                constraint_relation_packetname = constraint_dict["PacketInfo"]["Constraint"][1]
                constraint_relation_parametername = constraint_dict["PacketInfo"]["Constraint"][2]
                try:
                    constraint_value = self.phase_var["Pkt_Parameter_Dict"][constraint_relation_packetname][
                        constraint_relation_parametername]
                except:
                    alt_name = "Maximum_QoS" if constraint_relation_parametername == "Maximum_Qos" else \
                        ("Maximum_Qos" if constraint_relation_parametername == "Maximum_QoS" else None)
                    if alt_name:
                        try:
                            constraint_value = self.phase_var["Pkt_Parameter_Dict"][constraint_relation_packetname][alt_name]
                        except Exception:
                            constraint_value = self.default_missing_relation_value(
                                constraint_relation_packetname, constraint_relation_parametername)
                    else:
                        constraint_value = self.default_missing_relation_value(
                            constraint_relation_packetname, constraint_relation_parametername)

                if constraint_relation_parametername == "Packet_Identifier" and isinstance(constraint_value, str):
                    constraint_value = [constraint_value[0:2], constraint_value[2:4]]

                return constraint_operator, constraint_value, constraint_relation_packetname, constraint_relation_parametername

        elif constraint_property in ["Status", "Encoding"]:
            constraint_value = constraint_dict["PacketInfo"]["Constraint"]

            return constraint_value
        else:
            exit(f"compare_packet_with_constraint gain_constraint_var error:\n {constraint_dict}")


    def parse_pkt_to_dict(self):
        try:
            status_code = self.handle_network_response()
        except FunctionTimedOut:
            status_code = 1
            print("timeout")
        except Exception as e:
            self.compare_error_flag = True
            print(f"Unexpected error: {e}")
            return
        if status_code == -1:
            self.compare_fail_flag = True
            return
        if status_code == 1:
            # 说明出现了无法被解码的响应
            self.compare_error_flag = True
            return
        if self.parser_initalizer is None:
            self.compare_error_flag = True
            return
        packet_dict_G = self.parser_initalizer.parser.G_fields
        packet_dict_H = self.parser_initalizer.parser.H_fields

        return {**packet_dict_H, **packet_dict_G}

    def parse_pkt_to_pkt_type(self):
        packet_dict = self.parse_pkt_to_dict()

        if packet_dict == None:
            return None

        # 没有变异的情况下，仅判断数据包类型
        if packet_dict["FixedHeader"] == "e0":
            packetname = "DISCONNECT"
        elif packet_dict["FixedHeader"] == "d0":
            packetname = "PINGRESP"
        elif packet_dict["FixedHeader"] == "c0":
            packetname = "PINGREQ"
        elif packet_dict["FixedHeader"] == "f0":
            packetname = "AUTH"
        elif packet_dict["FixedHeader"] == "b0":
            packetname = "UNSUBACK"
        elif packet_dict["FixedHeader"] == "a0":
            packetname = "UNSUBSCRIBE"
        elif packet_dict["FixedHeader"] == "90":
            packetname = "SUBACK"
        elif packet_dict["FixedHeader"] == "40":
            packetname = "PUBACK"
        elif packet_dict["FixedHeader"] == "50":
            packetname = "PUBREC"
        elif packet_dict["FixedHeader"] == "62":
            packetname = "PUBREL"
        elif packet_dict["FixedHeader"] == "70":
            packetname = "PUBCOMP"
        elif isinstance(packet_dict["FixedHeader"], str) and packet_dict["FixedHeader"].startswith("3"):
            packetname = "PUBLISH"
        elif packet_dict["FixedHeader"] == "20":
            packetname = "CONNACK"
        elif packet_dict["FixedHeader"] == "10":
            packetname = "CONNECT"
        else:
            self.compare_fail_flag = True
            return

        return packetname

    def packet_types_in_payload(self):
        packet_names = {
            1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK",
            5: "PUBREC", 6: "PUBREL", 7: "PUBCOMP", 8: "SUBSCRIBE",
            9: "SUBACK", 10: "UNSUBSCRIBE", 11: "UNSUBACK",
            12: "PINGREQ", 13: "PINGRESP", 14: "DISCONNECT", 15: "AUTH",
        }
        try:
            payload = bytes.fromhex(self.payload)
        except (TypeError, ValueError):
            return []
        result = []
        offset = 0
        while offset < len(payload):
            result.append(packet_names.get(payload[offset] >> 4, "UNKNOWN"))
            cursor = offset + 1
            multiplier = 1
            remaining = 0
            for _ in range(4):
                if cursor >= len(payload):
                    return result
                byte = payload[cursor]
                cursor += 1
                remaining += (byte & 0x7f) * multiplier
                if byte & 0x80 == 0:
                    break
                multiplier *= 128
            else:
                return result
            offset = cursor + remaining
        return result

    def packet_dict_satisfies_constraint(self, packet_info, packet_dict, packetname):
        if packet_info.get("PacketName") != packetname:
            return False
        parameter = packet_info["ParameterName"]
        property_name = packet_info["Property"]
        if parameter == "Packet_Length":
            value = len(self.payload) // 2
            present = True
        elif parameter == "Session_Present" and "Acknowledgement_Flags" in packet_dict:
            value = int(str(packet_dict["Acknowledgement_Flags"]), 16) & 1
            present = True
        elif parameter == "ReturnCode" and "Reason_Code" in packet_dict:
            value = packet_dict["Reason_Code"]
            present = value not in [None, ""]
        else:
            value = packet_dict.get(parameter)
            present = parameter in packet_dict and value not in [None, ""]
        wrapper = {"PacketInfo": packet_info}
        if property_name in {"Value", "Length"}:
            operator, expected = self.gain_constraint_var(wrapper)
            expected = self.process_hex_and_list(expected)
        elif property_name in {"Relation", "Length-Relation"}:
            operator, expected, _, _ = self.gain_constraint_var(wrapper)
            expected = self.process_hex_and_list(expected)
        elif property_name == "Status":
            expected = self.gain_constraint_var(wrapper)
            if expected == "SET":
                return present
            if expected == "UNSET":
                return not present
            if expected == "NEW_UNIQUE":
                assigned = self.phase_var.setdefault(
                    "Assigned_Client_Identifiers", set())
                if not present or value in assigned:
                    return False
                assigned.add(value)
                return True
            return False
        else:
            return False
        if not present:
            return False
        if property_name in {"Length", "Length-Relation"}:
            return self.check_length(operator, value, expected)
        return self.check_relation(operator, value, expected)

    def compare_server_parameter_oracles(self, parameter_rules):
        """Evaluate all applicable SERVER_ORACLE rules for the decoded packet."""
        packet_dict = self.parse_pkt_to_dict()
        packetname = self.parse_pkt_to_pkt_type()
        if packet_dict is None or packetname is None:
            self.compare_fail_flag = True
            return []
        failures = []
        for rule_index, rule in enumerate(parameter_rules, 1):
            if rule.get("Role") != "SERVER_ORACLE":
                continue
            for group_index, group in enumerate(rule.get("Parameter", []), 1):
                specifications = [
                    item for item in group.get("Specification", [])
                    if item.get("PacketName") in {packetname, "ALL"}
                ]
                if not specifications:
                    continue
                preconditions = [
                    item for item in group.get("Pre-Condition", [])
                    if item.get("PacketName") in {packetname, "ALL"}
                ]
                if not all(self.packet_dict_satisfies_constraint(
                        {**item, "PacketName": packetname}, packet_dict, packetname)
                           for item in preconditions):
                    continue
                for specification in specifications:
                    normalized = {**specification, "PacketName": packetname}
                    if not self.packet_dict_satisfies_constraint(
                            normalized, packet_dict, packetname):
                        failures.append({
                            "rule": rule.get("_RuleId", rule_index),
                            "group": group_index,
                            "packet": packetname,
                            "constraint": specification,
                        })
        if failures:
            self.compare_error_flag = True
        return failures

    def compare_packet_with_constraint(self, constraint_dict):
        if constraint_dict is None:
            return
        # 根据计算场景
        try:
            status_code = self.handle_network_response()
        except FunctionTimedOut:
            status_code = 1
        except Exception as e:
            self.compare_error_flag = True
            print(f"Unexpected error: {e}")
            return 1
        if status_code == -1:
            self.compare_fail_flag = True
            return
        if status_code == 1:
            # 说明出现了无法被解码的响应
            self.compare_error_flag = True
            return 1
        if self.parser_initalizer is None:
            self.compare_error_flag = True
            return
        packet_dict_G = self.parser_initalizer.parser.G_fields
        packet_dict_H = self.parser_initalizer.parser.H_fields

        # packet_dict = dict(packet_dict_H.items() + packet_dict_G.items())
        packet_dict = {**packet_dict_H, **packet_dict_G}
        packet_info = constraint_dict.get("PacketInfo", {})
        prohibited = packet_info.get("ProhibitedPackets", []) \
            if isinstance(packet_info, dict) else []
        if any(name in prohibited for name in self.packet_types_in_payload()):
            self.compare_error_flag = True
            return

        # return packet_dict
        # 没有变异的情况下，仅判断数据包类型
        if packet_dict["FixedHeader"] == "e0":
            packetname = "DISCONNECT"
        elif packet_dict["FixedHeader"] == "d0":
            packetname = "PINGRESP"
        elif packet_dict["FixedHeader"] == "c0":
            packetname = "PINGREQ"
        elif packet_dict["FixedHeader"] == "f0":
            packetname = "AUTH"
        elif packet_dict["FixedHeader"] == "b0":
            packetname = "UNSUBACK"
        elif packet_dict["FixedHeader"] == "a0":
            packetname = "UNSUBSCRIBE"
        elif packet_dict["FixedHeader"] == "90":
            packetname = "SUBACK"
        elif packet_dict["FixedHeader"] == "40":
            packetname = "PUBACK"
        elif packet_dict["FixedHeader"] == "50":
            packetname = "PUBREC"
        elif packet_dict["FixedHeader"] == "62":
            packetname = "PUBREL"
        elif packet_dict["FixedHeader"] == "70":
            packetname = "PUBCOMP"
        elif isinstance(packet_dict["FixedHeader"], str) and packet_dict["FixedHeader"].startswith("3"):
            packetname = "PUBLISH"
        elif packet_dict["FixedHeader"] == "20":
            packetname = "CONNACK"
        elif packet_dict["FixedHeader"] == "10":
            packetname = "CONNECT"
        else:
            self.compare_fail_flag = True
            return

        # 将解析结果添加进全局测试变量
        self.phase_var["Pkt_Parameter_Dict"].update({packetname: packet_dict})
        self.phase_var.setdefault("Packet_History", {}).setdefault(
            packetname, []).append(dict(packet_dict))
        if packetname in {"PUBACK", "PUBCOMP", "SUBACK", "UNSUBACK"}:
            identifier = packet_dict.get("Packet_Identifier")
            try:
                if isinstance(identifier, (list, tuple)):
                    identifier = int("".join(str(part) for part in identifier), 16)
                elif isinstance(identifier, str):
                    identifier = int(identifier, 16)
                else:
                    identifier = int(identifier)
                self.phase_var.setdefault(
                    "In_Flight_Packet_Identifiers", set()).discard(identifier)
                if packetname == "PUBCOMP":
                    self.phase_var.setdefault(
                        "Completed_QoS2_Packet_Identifiers", set()).add(identifier)
            except (TypeError, ValueError):
                pass
        if packetname in {"PUBACK", "PUBREC", "PUBCOMP"}:
            identifier = packet_dict.get("Packet_Identifier")
            try:
                if isinstance(identifier, (list, tuple)):
                    identifier = int("".join(str(part) for part in identifier), 16)
                else:
                    identifier = int(str(identifier), 16)
            except (TypeError, ValueError):
                identifier = None
            if identifier:
                if packetname in {"PUBACK", "PUBREC"}:
                    self.phase_var.setdefault(
                        "Unacknowledged_PUBLISH_Identifiers", set()).discard(identifier)
                if packetname == "PUBCOMP":
                    self.phase_var.setdefault(
                        "Unacknowledged_PUBREL_Identifiers", set()).discard(identifier)

        if "ParameterName" not in constraint_dict["PacketInfo"]:
            if packetname == constraint_dict["PacketInfo"]:
                return
            else:
                self.compare_fail_flag = True
                return
        else:
            if packetname != constraint_dict["PacketInfo"]["PacketName"]:
                self.compare_fail_flag = True
                return

        # if packetname == constraint_dict["PacketInfo"]["PacketName"]:
        #     if "ParameterName" not in constraint_dict["PacketInfo"]:
        #         return
        # else:
        #     self.compare_fail_flag = True
        #     return

        constraint_parameter = constraint_dict["PacketInfo"]["ParameterName"]
        constraint_property = constraint_dict["PacketInfo"]["Property"]
        if constraint_property in ["Value", "Length"]:
            constraint_operator, constraint_value = self.gain_constraint_var(constraint_dict)
            constraint_value = self.process_hex_and_list(constraint_value)
        elif constraint_property == "Status":
            constraint_value = self.gain_constraint_var(constraint_dict)
        elif constraint_property == "Encoding":
            pass
        elif constraint_property in ["Relation", "Length-Relation"]:
            constraint_operator, constraint_value, constraint_relation_packetname, constraint_relation_parametername = self.gain_constraint_var(constraint_dict)
            constraint_value = self.process_hex_and_list(constraint_value)
        else:
            exit(f"compare_packet_with_constraint constraint_property error:\n {constraint_dict}")

        if constraint_parameter == "Packet_Length":
            packet_value = len(self.payload) // 2
        elif constraint_parameter == "Session_Present" and \
                "Acknowledgement_Flags" in packet_dict:
            packet_value = int(str(packet_dict["Acknowledgement_Flags"]), 16) & 1
        elif constraint_parameter == "ReturnCode" and "Reason_Code" in packet_dict:
            packet_value = packet_dict["Reason_Code"]
        elif constraint_parameter in packet_dict:
            packet_value = packet_dict[constraint_parameter]
        else:
            self.compare_fail_flag = True
            return

        if constraint_property in ["Value", "Relation", "Length-Relation"]:
            if self.check_relation(constraint_operator, packet_value, constraint_value):
                self.compare_error_flag = False
            else:
                self.compare_error_flag = True
        elif constraint_property == "Status":
            if constraint_value == "SET":
                if constraint_parameter in packet_dict:
                    if len(str(packet_dict_G.get(constraint_parameter, ""))) != 0 or \
                            len(str(packet_dict_H.get(constraint_parameter, ""))) != 0:
                        self.compare_error_flag = False
                    else:
                        self.compare_error_flag = True
            elif constraint_value == "UNSET":
                if constraint_parameter not in packet_dict:
                    self.compare_error_flag = False
                elif len(str(packet_dict_G.get(constraint_parameter, ""))) == 0 and \
                        len(str(packet_dict_H.get(constraint_parameter, ""))) == 0:
                    self.compare_error_flag = False
                else:
                    self.compare_error_flag = True
            else:
                exit(f"constraint parse fail in mqtt_decoder.compare_packet_with_constraint:\n {constraint_dict}")
        elif constraint_property == "Length":
            if self.check_length(constraint_operator, packet_value, constraint_value):
                self.compare_error_flag = False
            else:
                self.compare_error_flag = True

        if not self.compare_error_flag:
            for additional in constraint_dict["PacketInfo"].get(
                    "AdditionalConstraints", []):
                if not self.packet_dict_satisfies_constraint(
                        additional, packet_dict, packetname):
                    self.compare_error_flag = True
                    break
        if not self.compare_error_flag and \
                constraint_dict["PacketInfo"].get("ProcessState") == "NEW":
            identifier = packet_dict.get("Packet_Identifier")
            try:
                if isinstance(identifier, (list, tuple)):
                    identifier = int("".join(str(part) for part in identifier), 16)
                elif isinstance(identifier, str):
                    identifier = int(identifier, 16)
                else:
                    identifier = int(identifier)
            except (TypeError, ValueError):
                self.compare_error_flag = True
            else:
                new_process = self.phase_var.get(
                    "New_Process_Packet_Identifiers", set())
                if identifier not in new_process:
                    self.compare_error_flag = True
                else:
                    new_process.discard(identifier)

    def check_length(self, operator, packet_value, constraint_value):
        if operator == "<":
            return len(packet_value) < constraint_value
        elif operator == "<=":
            return len(packet_value) <= constraint_value
        elif operator == ">":
            return len(packet_value) > constraint_value
        elif operator == ">=":
            return len(packet_value) >= constraint_value
        elif operator in ["==", "="]:
            return len(packet_value) == constraint_value
        elif operator == "!=":
            return len(packet_value) != constraint_value
        else:
            print("Invalid operator")
            return False


    def check_relation(self, operator, packet_value, constraint_value):
        # 处理json中的16进制数
        if isinstance(packet_value, str) and packet_value.startswith("0x") and len(packet_value) < 5:
            packet_value = int(packet_value, 16)
        def normalize(value):
            if isinstance(value, list):
                try:
                    return int("".join(str(x) for x in value), 16)
                except Exception:
                    return value
            if isinstance(value, str):
                try:
                    if value.lower().startswith("0x"):
                        return int(value, 16)
                    return int(value, 16) if all(c in "0123456789abcdefABCDEF" for c in value) else int(value)
                except Exception:
                    return value
            return value

        if operator in {"in", "all in"}:
            allowed = [normalize(item) for item in constraint_value]
            if operator == "in":
                return normalize(packet_value) in allowed
            return isinstance(packet_value, (list, tuple)) and all(
                normalize(item) in allowed for item in packet_value)

        packet_value = normalize(packet_value)
        constraint_value = normalize(constraint_value)

        try:
            if operator == "<":
                return packet_value < constraint_value
            elif operator == "<=":
                return packet_value <= constraint_value
            elif operator == ">":
                return packet_value > constraint_value
            elif operator == ">=":
                return packet_value >= constraint_value
            elif operator in ["==", "="]:
                return packet_value == constraint_value
            elif operator == "!=":
                return packet_value != constraint_value
            else:
                print("Invalid operator")
                return False
        except TypeError:
            self.compare_fail_flag = True
            return False

def parse_local_packet():
    """
    parse_result = decode_mqtt_packet(hex_str)
    """
    # 打开文件
    with open("../libs/puback_pkt.txt", "r") as file:
        # 初始化一个空列表，用于存储提取出的 payload
        payloads = []

        # 逐行读取文件内容
        for line in file:
            # 检查当前行是否包含 "Sending payload:"，如果是则提取 payload 并添加到列表中
            if "Sending payload:" in line:
                # 使用字符串切片提取 payload，并去除首尾的空白字符
                payload = line.split("Sending payload:")[1].strip()
                # payload = payload.encode(encoding='utf-8')
                parse_result = MQTT_Decoder(payload)
                parse_result.handle_network_response()
                print(parse_result.parser_initalizer.parser.G_fields)
                print(parse_result.parser_initalizer.parser.H_fields)
                # 将提取出的 payload 添加到列表中
                # payloads.append(payload)
                # print(f"===={payload}====")

    # for payload in payloads:
    #     # 使用 decode_mqtt_packet 函数解析 payload
    #     parse_result = MQTT_Decoder(payload)
    #     parse_result.handle_network_response()
    #     print(parse_result.parser_initalizer.parser.G_fields)
    #     print(parse_result.parser_initalizer.parser.H_fields)

if __name__ == "__main__":
    parse_local_packet()
