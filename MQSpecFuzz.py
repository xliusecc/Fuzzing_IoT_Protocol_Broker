from libs.IPM_Packet import MQTT_Interprocedual
from libs.Mutation_Operator import Parameter_Operator, Mutation_Operator, Sequence_Operator, Mutation_Space
from mqtt_decoder.mqtt_decoder import MQTT_Decoder
from mqtt_coder import connect, connack, publish, puback, pubrec, pubrel, pubcomp, subscribe, suback, unsubscribe, unsuback, pingreq, pingresp, disconnect, auth
from libs.Seed_Selection import Seeds_Pool
from libs.utils import *
from libs.config import ConfigManager

import json
import os
import traceback
import copy
import functools
import signal
from pprint import pprint
try:
    from func_timeout import func_set_timeout, FunctionTimedOut
except ModuleNotFoundError:  # Offline/unit-test fallback; real fuzzing can install requirements.txt.
    class FunctionTimedOut(TimeoutError):
        pass

    def func_set_timeout(_seconds):
        def decorator(func):
            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                # Linux/WSL fallback used when the third-party func_timeout
                # package is unavailable.  It is intentionally lightweight and
                # keeps long-running packet generation from blocking the real
                # broker runner forever.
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
import selectors
from time import sleep
import atexit

# def load_config(config_path='./config.json'):
#     with open(config_path) as f:
#         config = json.load(f)
#     return config
#
#
# config = load_config()

# 获取单例实例
config_manager = ConfigManager()
# 获取配置
config = config_manager.get_config()


debug_info_file = './data/debug_for_constraint.json'


class Fuzzing_Var:
    def __init__(self):
        self.start_fuzzing_time = datetime.datetime.now()
        self.total_fuzzing_times = 0
        self.total_protocol_error = 0
        self.sent_packets = 0
        self.dos_count = 0
        self.crash_count = 0
        self.current_proc = None
        self.radamsa_fuzz_flag = False
        self.fuzz_iter_count = 0

        self.counter = {
            "connectionrefused": 0,
            "connectionreset": 0,
            "brokenpipe": 0,
            "timeout": 0
        }

        self.dos_tmp_pkt = ""
        self.current_pkt_bytearray = ""
        self.current_pkt_hex = ""
        self.current_response_pkt = ""
        self.this_round_pkt_hex = ""

        self.current_pkt_template = []
        self.error_parse_counter = 0

    # def get_fuzzing_during_time(self):
    #     during_time = datetime.datetime.now() - self.start_fuzzing_time
    #     return during_time.strftime("%d%H%M%S")
        # return during_time
    def get_fuzzing_during_time(self):
        during_time = datetime.datetime.now() - self.start_fuzzing_time
        days, seconds = during_time.days, during_time.seconds
        hours = seconds // 3600
        minutes = (seconds % 3600) // 60
        seconds = (seconds % 60)
        return "{:02d}{:02d}{:02d}{:02d}".format(days, hours, minutes, seconds)

    def print_fuzzing_state_var_with_simple_ui(self):
        print("Fuzzing_Var Information:")
        print(f"Start Fuzzing Time     : {self.start_fuzzing_time}")
        print(f"Total Fuzzing Times    : {self.total_fuzzing_times}")
        print(f"Sent Packets           : {self.sent_packets}")
        # print(f"Total Protocol Error   : {self.total_protocol_error}")
        print(f"DoS Count              : {self.dos_count}")
        print(f"Crash Count            : {self.crash_count}")
        # print(f"Current Process        : {self.current_proc}")
        # print(f"Radamsa Fuzz Flag      : {self.radamsa_fuzz_flag}")
        print(f"Fuzz Iteration Count   : {self.fuzz_iter_count}")
        print("Counter:")
        for key, value in self.counter.items():
            print(f"  {key}             : {value}")


class MQSpecFuzzer:
    PROPERTY_NAMES = {
        "Payload_Format_Indicator", "Message_Expiry_Interval", "Content_Type", "Response_Topic",
        "Correlation_Data", "Subscription_Identifier", "Session_Expiry_Interval",
        "Assigned_Client_Identifier", "Server_Keep_Alive", "Authentication_Method",
        "Authentication_Data", "Request_Problem_Information", "Request_Response_Information",
        "Response_Information", "Server_Reference", "Reason_String", "Receive_Maximum",
        "Topic_Alias_Maximum", "Topic_Alias", "Maximum_QoS", "Maximum_Qos",
        "Retain_Available", "User_Property", "Maximum_Packet_Size",
        "Wildcard_Subscription_Available", "Subscription_Identifier_Available",
        "Shared_Subscription_Available", "Will_Delay_Interval"
    }
    ONE_BYTE_PROPERTIES = {
        "Payload_Format_Indicator", "Request_Problem_Information",
        "Request_Response_Information", "Maximum_QoS", "Maximum_Qos",
        "Retain_Available", "Wildcard_Subscription_Available",
        "Subscription_Identifier_Available", "Shared_Subscription_Available"
    }
    TWO_BYTE_PROPERTIES = {"Receive_Maximum", "Topic_Alias_Maximum", "Topic_Alias", "Server_Keep_Alive"}
    FOUR_BYTE_PROPERTIES = {
        "Message_Expiry_Interval", "Session_Expiry_Interval",
        "Will_Delay_Interval", "Maximum_Packet_Size"
    }

    def __init__(self, start_broker=True, run_dir=None, broker_cmd=None, allow_existing_broker=False):
        self.ipm_obj = MQTT_Interprocedual()
        self.ipm_obj.build_interprocedual_model("./sequence_constraint.json")
        # self.ipm_obj.generate_phase_image()
        self.seed_pool = Seeds_Pool()
        # self.parameter_constraint = Parameter_Operator().load_parameter_constraint(config["parameter_constraints_json_path"])
        self.sequence_constraint_dict = {}
        self.load_sequence_constraint("./sequence_constraint.json")
        with open("./parameter_constraint.json", "r") as parameter_file:
            self.server_parameter_oracles = [
                {**rule, "_RuleId": index}
                for index, rule in enumerate(json.load(parameter_file), 1)
                if rule.get("Role") == "SERVER_ORACLE"
            ]

        self.packet_identifier_list = []
        self.client_id_list = []

        self.Fuzzing_Var = Fuzzing_Var()
        self.run_dir = run_dir
        self.broker_log_path = None
        self.current_sequence_repr = []
        self.current_trigger_tokens = []
        self.last_network_error = None
        self.last_network_closed_after_response = False
        self.allow_existing_broker = allow_existing_broker
        if self.run_dir is not None:
            os.makedirs(self.run_dir, exist_ok=True)
            self.broker_log_path = os.path.join(self.run_dir, "broker.log")
            config["crash_pcap_path"] = os.path.join(self.run_dir, "crash_pcap")
            config["dos_pcap_path"] = os.path.join(self.run_dir, "dos_pcap")
            config["crash_log_file"] = os.path.join(self.run_dir, "legacy_crash.log")
            config["dos_log_file"] = os.path.join(self.run_dir, "legacy_dos.log")
            config["compliance_response_path"] = os.path.join(self.run_dir, "response.csv")
            config["error_response_log"] = os.path.join(self.run_dir, "error_response.log")
            config["error_response_count"] = os.path.join(self.run_dir, "error_counter.log")
            for path_key in ["crash_pcap_path", "dos_pcap_path"]:
                os.makedirs(config[path_key], exist_ok=True)
        broker_cmd = broker_cmd or config.get("mqtt_broker_start_cmd")
        if start_broker:
            self.Fuzzing_Var.current_proc = start_mqtt_broker(
                broker_cmd,
                log_path=self.broker_log_path,
                host=config["sut-info"]["host"],
                port=config["sut-info"]["port"],
                allow_existing=allow_existing_broker,
            )

        self.Socket_Var = {
            "Client_Id": None,
            "MQTT_Version": config["sut-info"]["version"]
        }
        self.Phase_State_Var = {
            "Qos": None,
            "Packet_Identifier": None,
            "Pkt_Parameter_Dict": {},
            "Packet_History": {},
            "In_Flight_Packet_Identifiers": set(),
            "Completed_QoS2_Packet_Identifiers": set(),
            "New_Process_Packet_Identifiers": set(),
            "Unacknowledged_PUBLISH_Identifiers": set(),
            "Unacknowledged_PUBREL_Identifiers": set(),
            "Assigned_Client_Identifiers": set(),
            "SUT_Capabilities": {
                "Maximum_Will_Qos": config.get("sut-info", {}).get(
                    "maximum_will_qos", 2),
            },
            # "Pkt_Parameter_List": []
        }
        self.parameter_mutation_space = Mutation_Space()

        self.sequence_mutate_flag = False
        self.terminal_fuzzing_flag = False
        self.current_seed_template = None

        self.cve_num_set = set()
        self.unexpected_testcase = 0

        # atexit.register(lambda: self.safe_exit())

    def load_sequence_constraint(self, sequence_constraint_path):
        with open(sequence_constraint_path, "r") as f:
            self.sequence_constraint_dict = json.load(f)

    def log_event(self, event, **fields):
        record = {
            "time": datetime.datetime.now().isoformat(),
            "event": event,
            "round": self.Fuzzing_Var.fuzz_iter_count,
            **fields,
        }
        line = json.dumps(self.truncate_for_log(record), default=str, ensure_ascii=False)
        if event != "response":
            print(line)
        if self.run_dir is not None:
            os.makedirs(self.run_dir, exist_ok=True)
            with open(os.path.join(self.run_dir, "fuzzer.log"), "a") as f:
                f.write(line + "\n")

    def truncate_for_log(self, value, max_string=1024, max_items=20, depth=0):
        """Keep long-run logs bounded even when a mutation creates huge data."""
        if depth > 5:
            return "<truncated-depth>"
        if isinstance(value, str):
            if len(value) > max_string:
                return value[:max_string] + f"...<truncated {len(value) - max_string} chars>"
            return value
        if isinstance(value, bytes):
            text = value.hex()
            if len(text) > max_string:
                return text[:max_string] + f"...<truncated {len(text) - max_string} hex chars>"
            return text
        if isinstance(value, dict):
            items = list(value.items())
            truncated = {
                str(k): self.truncate_for_log(v, max_string=max_string, max_items=max_items, depth=depth + 1)
                for k, v in items[:max_items]
            }
            if len(items) > max_items:
                truncated["..."] = f"<truncated {len(items) - max_items} keys>"
            return truncated
        if isinstance(value, (list, tuple)):
            out = [self.truncate_for_log(v, max_string=max_string, max_items=max_items, depth=depth + 1)
                   for v in list(value)[:max_items]]
            if len(value) > max_items:
                out.append(f"<truncated {len(value) - max_items} items>")
            return out
        return value

    def write_run_artifact(self, filename, content, mode="w"):
        if self.run_dir is None:
            return
        os.makedirs(self.run_dir, exist_ok=True)
        with open(os.path.join(self.run_dir, filename), mode) as f:
            f.write(content)

    def serialize_phase_list(self, phase_obj_list):
        serialized = []
        for phase_index, phase in enumerate(phase_obj_list):
            for qos, trigger_obj_list in phase.items():
                phase_entry = {
                    "phase_index": phase_index,
                    "qos": qos,
                    "triggers": []
                }
                for trigger_obj in trigger_obj_list:
                    phase_entry["triggers"].append({
                        "token": getattr(trigger_obj, "constraint_token", None),
                        "trigger_num": getattr(trigger_obj, "trigger_num", None),
                        "constraint": trigger_obj.get_trigger_constraint(),
                    })
                serialized.append(phase_entry)
        return serialized

    def save_last_context(self):
        if self.run_dir is None:
            return
        self.write_run_artifact("last_sequence.json", json.dumps(self.current_sequence_repr, indent=2, default=str))
        self.write_run_artifact("last_packet.hex", str(self.Fuzzing_Var.current_pkt_hex or ""))

    def packet_name_from_constraint(self, pkt_constraint):
        if pkt_constraint["Mode"] == "compliance":
            packet_name = pkt_constraint["PacketInfo"]
        else:
            packet_name = pkt_constraint["PacketInfo"]["PacketName"]
        if packet_name in ["C_AUTH", "S_AUTH"]:
            return "AUTH"
        return packet_name

    def _qos_to_int(self, qos, default=0):
        if isinstance(qos, int):
            return qos
        if isinstance(qos, str):
            try:
                return int(qos)
            except ValueError:
                pass
        try:
            return int(default)
        except Exception:
            return 0

    def packet_expects_response(self, packet_name, qos=None, response_constraint=None):
        """Return whether the socket should be drained after sending a packet.

        The diagnostic option mutation-settings.expect_response_mode allows
        online A/B testing:
          - "paired": reproduce the old behavior, i.e. only wait when the ICM
            matched an immediately following SERVER constraint.
          - "protocol": wait whenever the MQTT packet semantics imply a broker
            response, even if the ICM pairing missed it.
        """
        if config["mutation-settings"].get("expect_response_mode", "protocol") == "paired":
            return response_constraint is not None
        if packet_name == "PUBLISH":
            # For PUBLISH, response semantics are determined by the actual
            # QoS bits in the packet.  A parameter mutation can change QoS from
            # 1/2 to 0 after the ICM pair has been selected; waiting for a
            # PUBACK/PUBREC in that case creates a false timeout and an
            # incorrect mutation-energy decrease.
            return self._qos_to_int(qos, self.Phase_State_Var.get("Qos", 0)) > 0
        if response_constraint is not None:
            return True
        if packet_name in {"CONNECT", "SUBSCRIBE", "UNSUBSCRIBE", "PUBREL", "PINGREQ"}:
            return True
        return False

    def response_satisfies_action(self, response_code, response_constraint):
        packet_info = response_constraint.get("PacketInfo", {}) \
            if isinstance(response_constraint, dict) else {}
        if not isinstance(packet_info, dict):
            return None
        if packet_info.get("Action") != "CCASP":
            return None
        closed_errors = {
            "ConnectionClosed", "ConnectionResetError", "BrokenPipeError",
            "ConnectionAbortedError",
        }
        return (
            response_code == -1 and self.last_network_error in closed_errors
        ) or self.last_network_closed_after_response

    def fatal_server_packet_close_oracle(self, response_code, response_hex):
        if not response_hex:
            return None
        decoder = MQTT_Decoder(
            "oracle", "", response_hex,
            protocol_version=self.Socket_Var["MQTT_Version"],
            phase_var=self.Phase_State_Var)
        packet_name = decoder.parse_pkt_to_pkt_type()
        packet_dict = decoder.parse_pkt_to_dict() or {}
        if packet_name not in {"CONNACK", "DISCONNECT"}:
            return None
        try:
            reason = int(str(packet_dict.get("Reason_Code")), 16)
        except (TypeError, ValueError):
            return None
        if reason < 0x80:
            return None
        return self.response_satisfies_action(
            response_code, {"PacketInfo": {"Action": "CCASP"}})

    def publish_hex_expects_response(self, packet_hex):
        """Return whether a concrete PUBLISH wire packet has QoS > 0."""
        try:
            first_byte = int(str(packet_hex)[:2], 16)
            if (first_byte >> 4) != 3:
                return False
            qos = (first_byte >> 1) & 0x03
            return qos > 0
        except Exception:
            return True

    def fallback_generate_packet(self, pkt_constraint):
        packet_name = self.packet_name_from_constraint(pkt_constraint)
        if packet_name in {"CONNECT", "PUBLISH", "PUBREL", "SUBSCRIBE", "UNSUBSCRIBE", "DISCONNECT", "AUTH"}:
            try:
                parameter_dict = self.select_seed(packet_name)
                parameter_dict = self.sanitize_packet_parameters(packet_name, parameter_dict, pkt_constraint)
                self.current_seed_template = parameter_dict
                if packet_name == "CONNECT":
                    return connect.Connect("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                if packet_name == "PUBLISH":
                    return publish.Publish("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                if packet_name == "PUBREL":
                    return pubrel.Pubrel("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                if packet_name == "SUBSCRIBE":
                    return subscribe.Subscribe("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                if packet_name == "UNSUBSCRIBE":
                    return unsubscribe.Unsubscribe("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                if packet_name == "DISCONNECT":
                    return disconnect.Disconnect("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                if packet_name == "AUTH":
                    return auth.Auth(protocol_version=self.Socket_Var["MQTT_Version"]).toString()
            except Exception as exc:
                self.log_event("stateful_fallback_failed", packet=packet_name, error=repr(exc))
        return self.gain_packet({"PacketName": packet_name}, None, generate_mode=True)

    def restart_broker(self, reason="restart"):
        self.log_event("broker_restart", reason=reason)
        terminate_process(self.Fuzzing_Var.current_proc)
        self.Fuzzing_Var.current_proc = start_mqtt_broker(
            config["mqtt_broker_start_cmd"],
            log_path=self.broker_log_path,
            host=config["sut-info"]["host"],
            port=config["sut-info"]["port"],
            allow_existing=self.allow_existing_broker,
        )

    def experiment_for_compliance_interaction(self):
        pass

    def testing_traverse_ipm(self):
        phase_list = self.generate_interaction_sequence()
        pkt_and_response_list = self.match_pkt_and_response(phase_list)
        pprint(pkt_and_response_list)

        self.Socket_Var["ClientId"] = self.generate_mqtt_id("ClientId")
        self.Phase_State_Var["Pkt_Parameter_Dict"] = {}
        self.Phase_State_Var["Packet_History"] = {}
        self.Phase_State_Var["In_Flight_Packet_Identifiers"] = set()
        self.Phase_State_Var["Completed_QoS2_Packet_Identifiers"] = set()
        self.Phase_State_Var["New_Process_Packet_Identifiers"] = set()
        self.Phase_State_Var["Unacknowledged_PUBLISH_Identifiers"] = set()
        self.Phase_State_Var["Unacknowledged_PUBREL_Identifiers"] = set()
        for matched_dict in pkt_and_response_list:
            QoS = list(matched_dict.keys())[0]
            pair_list = matched_dict[QoS]

            self.set_phase_state_var(QoS)
            for pair in pair_list:
                if self.terminal_fuzzing_flag:
                    break
                pkt_constraint = pair[0]
                response_constraint = pair[1]
                if pkt_constraint["Mode"] == "compliance":
                    packet_name = pkt_constraint["PacketInfo"]
                else:
                    packet_name = pkt_constraint["PacketInfo"]["PacketName"]
                pkt = self.gain_packet(pkt_constraint, response_constraint)
                print(f"{packet_name}: {pkt}")
                # pkt_bytearray = bytearray.fromhex(pkt)
                pkt_bytearray = hex_encode(pkt)

    def confirm_bug(self, pkt_name, pkt_constraint):
        if "PacketName" in pkt_constraint:
            pass

        # # CVE-2023-3592
        # if "WillProperty" in pkt_constraint:
        #     for willproperty_name in pkt_constraint["WillProperty"].keys():
        #         if willproperty_name not in ["Will_Delay_Interval", "Payload_Format_Indicator", "Message_Expiry_Interval", "Content_Type", "Content_Type", "Correlation_Data", "User_Property"]:
        #             self.cve_num_set.add("CVE-2023-3592")
        #             return "CVE-2023-3592"

        # CVE-2023-28366

        # CVE-2021-41039
        if "Property" in pkt_constraint:
            if "User_Property" in pkt_constraint["Property"] and len(pkt_constraint["Property"]["User_Property"]) > 100:
                self.cve_num_set.add("CVE-2021-41039")
                return "CVE-2021-41039"

        # # CVE-2021-34431: The problem occurs when sending a CONNECT packet with will flag and a will property(will delay interval), but without will topic and will message.
        # if "WillFlag" in pkt_constraint and pkt_constraint["WillFlag"] == 1 and "WillProperty" in pkt_constraint:
        #     if "Will_Delay_Interval" in pkt_constraint["WillProperty"]:
        #         if len(pkt_constraint["WillTopic"]) == 0 or len(pkt_constraint["WillPayload"]) == 0:
        #             self.cve_num_set.add("CVE-2021-34431")
        #             return "CVE-2021-34431"

        # CVE-2021-28166 : Crafted CONNACK

        # CVE-2021-33176 : VerneMQ DOS

        # CVE-2019-11778: sets a last will and testament, sets a will delay interval, sets a session expiry interval,
        # and the will delay interval is set longer than the session expiry interval, then a use after free error occurs,
        # which has the potential to cause a crash in some situations.
        if pkt_name == "CONNECT" and "WillProperty" in pkt_constraint and "WillFlag" in pkt_constraint:
            if "WillFlag" in pkt_constraint and pkt_constraint["WillFlag"] == 1:
                if "Will_Delay_Interval" in pkt_constraint["WillProperty"] and "Session_Expiry_Interval" in pkt_constraint["WillProperty"]:
                    # if pkt_constraint["Will_Delay_Interval"] > pkt_constraint["Session_Expiry_Interval"]:
                    self.cve_num_set.add("CVE-2019-11778")
                    return "CVE-2019-11778"

        # CVE-2019-0222 : unmarshing MQTT pkt in ActiveMQ


    @func_set_timeout(20)
    def start_fuzzing(self):
        """Run one fuzzing session/round against the broker.

        This method is intentionally fail-soft for long real-broker runs: any
        per-packet generation/network/decoder failure is logged and the current
        round is terminated, while the runner can continue with the next round.
        """
        if self.Fuzzing_Var.fuzz_iter_count % 100 == 0:
            os.makedirs(os.path.dirname(config["error_response_count"]), exist_ok=True)
            with open(config["error_response_count"], "a") as file:
                file.write(f"{self.Fuzzing_Var.error_parse_counter}\n")

        self.terminal_fuzzing_flag = False
        self.Fuzzing_Var.current_pkt_bytearray = b""
        self.Fuzzing_Var.current_pkt_hex = ""
        self.Fuzzing_Var.current_response_pkt = ""
        self.Fuzzing_Var.this_round_pkt_hex = ""
        self.Fuzzing_Var.fuzz_iter_count += 1
        self.Fuzzing_Var.total_fuzzing_times += 1
        self.Fuzzing_Var.current_pkt_template = []
        self.Phase_State_Var["Pkt_Parameter_Dict"] = {}
        self.Phase_State_Var["Packet_History"] = {}
        self.Phase_State_Var["In_Flight_Packet_Identifiers"] = set()
        self.Phase_State_Var["Completed_QoS2_Packet_Identifiers"] = set()
        self.Phase_State_Var["New_Process_Packet_Identifiers"] = set()
        self.Phase_State_Var["Unacknowledged_PUBLISH_Identifiers"] = set()
        self.Phase_State_Var["Unacknowledged_PUBREL_Identifiers"] = set()

        phase_list = self.generate_interaction_sequence()
        self.current_sequence_repr = self.serialize_phase_list(phase_list)
        self.current_traversed_icm_edges = list(getattr(self.ipm_obj, "traversed_edges", []))
        self.current_trigger_tokens = [
            trigger.get("token")
            for phase in self.current_sequence_repr
            for trigger in phase["triggers"]
            if trigger.get("token") is not None
        ]
        self.save_last_context()
        pkt_and_response_list = self.match_pkt_and_response(phase_list)

        sock = None
        try:
            try:
                sock = socket.create_connection(
                    (config["sut-info"]["host"], int(config["sut-info"]["port"])),
                    timeout=max(1.0, config["time_settings"].get("timeout_limit", 0.05) * 10),
                )
                sock.settimeout(max(1.0, config["time_settings"].get("timeout_limit", 0.05) * 10))
            except OSError as exc:
                self.Fuzzing_Var.counter["connectionrefused"] += 1
                self.Fuzzing_Var.total_protocol_error += 1
                self.last_network_error = type(exc).__name__
                self.log_event("connect_failed", error=repr(exc))
                self.handel_crash(1, expected_response=True, reason="connect_failed")
                return -1

            self.Socket_Var["ClientId"] = self.generate_mqtt_id("ClientId")
            for matched_dict in pkt_and_response_list:
                if self.terminal_fuzzing_flag:
                    break
                QoS = list(matched_dict.keys())[0]
                pair_list = matched_dict[QoS]

                self.set_phase_state_var(QoS)
                for pkt_constraint, response_constraint in pair_list:
                    if self.terminal_fuzzing_flag:
                        break
                    packet_name = self.packet_name_from_constraint(pkt_constraint)
                    expect_response = self.packet_expects_response(
                        packet_name, QoS, response_constraint)

                    try:
                        pkt = self.gain_packet(pkt_constraint, response_constraint)
                        if packet_name in {"DISCONNECT", "PUBREL"}:
                            pkt += self.sequence_mutator(packet_name)
                        pkt_bytearray = binascii.unhexlify(pkt)
                    except FunctionTimedOut as exc:
                        self.log_event("packet_generation_timeout", packet=packet_name, error=repr(exc), constraint=pkt_constraint)
                        pkt = self.fallback_generate_packet(pkt_constraint)
                        pkt_bytearray = binascii.unhexlify(pkt)
                        self.parameter_mutation_space.current_mutate_var = {
                            "status": False,
                            "packet": None,
                            "parameter": None,
                            "event": None
                        }
                    except Exception as exc:
                        self.log_event(
                            "packet_generation_error",
                            packet=packet_name,
                            error=repr(exc),
                            traceback=traceback.format_exc(limit=5),
                            constraint=pkt_constraint,
                            seed=self.current_seed_template,
                        )
                        if self.parameter_mutation_space.current_mutate_var["status"]:
                            self.parameter_mutation_space.current_mutate_var["event"] = -1
                        try:
                            pkt = self.fallback_generate_packet(pkt_constraint)
                            pkt_bytearray = binascii.unhexlify(pkt)
                        except Exception as fallback_exc:
                            self.log_event("packet_fallback_failed", packet=packet_name, error=repr(fallback_exc))
                            self.terminal_fuzzing_flag = True
                            break

                    self.Fuzzing_Var.current_pkt_bytearray = pkt_bytearray
                    self.Fuzzing_Var.current_pkt_hex = pkt
                    self.Fuzzing_Var.this_round_pkt_hex += pkt
                    self.save_last_context()
                    if packet_name == "PUBLISH":
                        expect_response = self.publish_hex_expects_response(pkt)

                    response_code = self.send_and_recv(
                        sock,
                        sleep_time=config["time_settings"].get("sleep_time", 0.02),
                        delay_time=config["time_settings"].get("timeout_limit", 0.05),
                        expect_response=expect_response,
                    )
                    self.Fuzzing_Var.sent_packets += 1

                    action_oracle = self.response_satisfies_action(
                        response_code, response_constraint)
                    if action_oracle is None:
                        action_oracle = self.fatal_server_packet_close_oracle(
                            response_code, self.Fuzzing_Var.current_response_pkt)
                    if action_oracle is False:
                        self.unexpected_testcase += 1
                        self.log_event(
                            "unexpected_action",
                            packet=packet_name,
                            response_constraint=response_constraint,
                            response=self.Fuzzing_Var.current_response_pkt,
                            network_error=self.last_network_error,
                        )
                    elif action_oracle is True:
                        self.terminal_fuzzing_flag = True

                    expected_action = pkt_constraint.get("PacketInfo", {}).get(
                        "ExpectedAction", {}) if isinstance(
                            pkt_constraint.get("PacketInfo"), dict) else {}
                    if str(expected_action.get("Object", "")).upper() == "CLIENT" and \
                            expected_action.get("Action") == "CCASP":
                        self.terminal_fuzzing_flag = True

                    if self.parameter_mutation_space.current_mutate_var["status"] is True:
                        try:
                            parse_code = self.parameter_mutation_space.parse_response(
                                response_code,
                                self.Fuzzing_Var.current_response_pkt,
                                expect_response=expect_response,
                                reward_no_feedback_empty=config["mutation-settings"].get(
                                    "reward_no_feedback_empty", False),
                                network_error=self.last_network_error,
                            )
                            if parse_code == 1:
                                self.Fuzzing_Var.error_parse_counter += 1
                        except Exception as exc:
                            self.log_event("mutation_response_parse_error", error=repr(exc))

                    crash_state = self.handel_crash(
                        response_code,
                        expected_response=expect_response,
                        reason=self.last_network_error,
                    )
                    if crash_state:
                        self.terminal_fuzzing_flag = True
                        break

                    if response_code == 0 and expect_response and \
                            self.Fuzzing_Var.current_response_pkt:
                        try:
                            self.decoder = MQTT_Decoder(
                                packet_name,
                                self.Fuzzing_Var.current_pkt_hex,
                                self.Fuzzing_Var.current_response_pkt,
                                protocol_version=self.Socket_Var["MQTT_Version"],
                                phase_var=self.Phase_State_Var,
                            )
                            pkt_type = self.decoder.parse_pkt_to_pkt_type()
                            if pkt_type == "DISCONNECT":
                                self.terminal_fuzzing_flag = True

                            self.decoder = MQTT_Decoder(
                                packet_name,
                                self.Fuzzing_Var.current_pkt_hex,
                                self.Fuzzing_Var.current_response_pkt,
                                protocol_version=self.Socket_Var["MQTT_Version"],
                                phase_var=self.Phase_State_Var,
                            )
                            if action_oracle is None:
                                self.decoder.compare_packet_with_constraint(response_constraint)
                                if self.decoder.compare_error_flag:
                                    self.seed_pool.add_testcase_to_pool(
                                        packet_name, pkt_constraint, response_constraint)
                                    self.unexpected_testcase += 1
                                    self.log_event(
                                        "unexpected_response",
                                        packet=packet_name,
                                        response_constraint=response_constraint,
                                        response=self.Fuzzing_Var.current_response_pkt,
                                    )
                            oracle_failures = self.decoder.compare_server_parameter_oracles(
                                self.server_parameter_oracles)
                            if oracle_failures:
                                self.unexpected_testcase += 1
                                self.log_event(
                                    "server_parameter_oracle_failed",
                                    packet=packet_name,
                                    failures=oracle_failures,
                                    response=self.Fuzzing_Var.current_response_pkt,
                                )
                        except Exception as exc:
                            self.Fuzzing_Var.error_parse_counter += 1
                            self.log_event(
                                "decoder_error",
                                packet=packet_name,
                                error=repr(exc),
                                traceback=traceback.format_exc(limit=5),
                                response=self.Fuzzing_Var.current_response_pkt,
                            )

                    if response_code == -1:
                        self.terminal_fuzzing_flag = True

            return 0
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


    def save_seed(self):
        pass

    def set_phase_state_var(self, qos):
        """
        设置当前Phase的状态变量
        """
        # # 提取pair_list中最大的Qos
        # tmp_qos_list = []
        # for pair in pair_list:
        #     (pkt_constraint, response_constraint) = pair.items()[0]
        #     # 设置Qos
        #     if pkt_constraint["Qos"] is not None and pkt_constraint["Qos"] != "Any":
        #         tmp_qos_list.append(pkt_constraint["Qos"])
        # qos_list = [x for x in tmp_qos_list if isinstance(x, int)]
        self.Phase_State_Var["Qos"] = qos
        self.Phase_State_Var["Packet_Identifier"] = self.generate_mqtt_id("Packet_Identifier")

        # 离线测试时启用
        # self.Phase_State_Var["Pkt_Parameter_Dict"] = {
        #     "PUBCOMP": {
        #         "Packet_Identifier": "rxdecdfvgtbhyjnmk"
        #     }
        # }
        # Do not clear Pkt_Parameter_Dict here: sequence constraints can be
        # cross-phase (for example, PUBLISH.Topic_Alias depends on the
        # preceding CONNACK.Topic_Alias_Maximum).  The dictionary is reset once
        # per generated session in start_fuzzing()/testing_traverse_ipm().

    def generate_interaction_sequence(self):
        phase_obj_list = self.ipm_obj.generate_mqtt_sequence()
        # for phase_list in phase_obj_list:
        #     # print("================")
        #     for qos, trigger_obj_list in phase_list.items():
        #         for trigger_obj in trigger_obj_list:
        #             constraint = trigger_obj.get_trigger_constraint()
        #             # pprint(constraint)
        self.current_traversed_icm_edges = list(getattr(self.ipm_obj, "traversed_edges", []))
        return phase_obj_list

    def get_traversed_icm_edges(self):
        return list(getattr(self.ipm_obj, "traversed_edges", []))

    def multi_arm_bandit(self, response_parser_result):
        pass

    def is_valid_seed_entry(self, seed):
        """Return True for packet parameter seeds, False for constraint wrappers.

        Older code appended unexpected-response constraint objects back into
        the seed pool; selecting those as packet templates removed required
        fields such as CONNECT.UsernameFlag and destabilized real runs.
        """
        return (
            isinstance(seed, dict)
            and "PacketInfo" not in seed
            and "Mode" not in seed
            and "Object" not in seed
        )

    def select_seed(self, packet_name, constraint=None):
        """
        根据数据包名称选择种子
        根据Qos选择种子
        更新Phase内的Packet_Identifier
        """
        qos = self.Phase_State_Var["Qos"]

        tmp_seed_list = []
        if packet_name not in ["CONNECT", "DISCONNECT", "PUBREL"]:
            for seed_template in self.seed_pool.pool.get(packet_name, []):
                # 找到列表中qos相符的种子
                if self.is_valid_seed_entry(seed_template) and seed_template.get("Qos") == qos:
                    tmp_seed_list.append(seed_template)
        else:
            tmp_seed_list = [
                seed_template for seed_template in self.seed_pool.pool.get(packet_name, [])
                if self.is_valid_seed_entry(seed_template)
            ]

        with open(config["mqtt_template_file"], "r") as f:
            template = copy.deepcopy(json.load(f).get(packet_name, {}))

        if len(tmp_seed_list) == 0:
            # Some packet types (notably AUTH in the current seed file) have a
            # coder/template but no seed corpus entry.  Use the template as a
            # compliant base instead of terminating offline traversal/fuzzing.
            selected_seed = {}
            selected_test_case = copy.deepcopy(template)
            if "Packet_Identifier" in selected_test_case:
                selected_test_case["Packet_Identifier"] = self.Phase_State_Var["Packet_Identifier"]
            if "Qos" in selected_test_case:
                selected_test_case["Qos"] = self.Phase_State_Var["Qos"]
            if "ClientId" in selected_test_case:
                selected_test_case["ClientId"] = self.Socket_Var["ClientId"]
            return selected_test_case

        if constraint is None:
            selected_seed = copy.deepcopy(random.choice(tmp_seed_list))
        else:
            # 根据约束条件选择种子
            selected_seed = copy.deepcopy(get_seed_from_constraint(tmp_seed_list, constraint))

        # debug info
        if selected_seed is None:
            self.log_event("seed_select_fallback", packet=packet_name, qos=qos, constraint=constraint)
            selected_seed = {}
        if template is None:
            exit(f"select_seed in template error: \n Qos: {qos} \n packet_name: {packet_name} \n constraint: {constraint} \n")

        template.update(selected_seed)
        selected_test_case = template

        if "Packet_Identifier" in selected_seed:
            selected_test_case["Packet_Identifier"] = self.Phase_State_Var["Packet_Identifier"]
        if "Qos" in selected_seed:
            selected_test_case["Qos"] = self.Phase_State_Var["Qos"]
        if "ClientId" in selected_seed:
            selected_test_case["ClientId"] = self.Socket_Var["ClientId"]

        # if "ClientID" in selected_seed:
        #     self.Phase_State_Var["ClientID"] = selected_seed["ClientID"]

        return selected_test_case

    def sequence_mutator(self, after_packet=None):
        sequence_mutation_rate = config["mutation-settings"]["sequence_mutation_rate"]
        if random.random() >= sequence_mutation_rate:
            return ''
        for rule in self.sequence_constraint_dict:
            sequence = rule.get("Sequence", [])
            for index, step in enumerate(sequence[:-1]):
                info = step.get("PacketInfo", {})
                following = sequence[index + 1]
                if info.get("PacketName") != after_packet or \
                        following.get("Action") != "StopSending":
                    continue
                forbidden = following.get("PacketInfo")
                if isinstance(forbidden, dict):
                    return self.gain_packet({
                        "Object": "CLIENT",
                        "Mode": "constraint",
                        "Qos": step.get("Qos", "Any"),
                        "PacketInfo": copy.deepcopy(forbidden),
                    })
                return self.gain_packet({"PacketName": "PINGREQ"}, generate_mode=True)
        return ''

    def parameter_mutator(self, parameter_dict, packet_name):
        parameter_mutation_rate = config["mutation-settings"]["parameter_mutation_rate"]
        parameter_constraint_mutation_rate = config["mutation-settings"]["parameter_constraint_mutation_rate"]
        single_radamsa_mutator_rate = config["mutation-settings"]["parameter_mutator_select_rate"]["single_radamsa_mutator"]
        multiple_radamsa_mutator = config["mutation-settings"]["parameter_mutator_select_rate"]["multiple_radamsa_mutator"]
        add_fields_rate = config["mutation-settings"]["parameter_mutator_select_rate"]["add_fields"]
        # 根据概率决定是否进行参数变异
        if random.random() < parameter_mutation_rate:
            mutator = Parameter_Operator(config, self.Phase_State_Var)
            if random.random() < parameter_constraint_mutation_rate:
                self.terminal_fuzzing_flag = True
                mutation_context = mutator.mutate_from_constraint(packet_name, parameter_dict)
                selected = mutation_context["constraint"]
                self.parameter_mutation_space.current_mutate_var.update({
                    "status": True,
                    "packet": packet_name,
                    "parameter": selected["ParameterName"],
                    "original_value": None,
                    "mutated_value": mutation_context["value"],
                    "constraint": selected,
                })
                return mutation_context
            else:
                X = random.random()
                try:
                    if 0 < X < add_fields_rate:
                        add_dict = mutator.mutate_by_add_fields(parameter_dict)
                        # 合并参数字段，可能出现字段重复的情况
                        # parameter_dict.update(add_dict)
                    elif add_fields_rate < random.random() < single_radamsa_mutator_rate:
                        radamsa_parameter = self.parameter_mutation_space.select_random_parameter(packet_name)
                        original_value, mutated_value = mutator.mutate_parameter_by_radamsa(
                            parameter_dict, radamsa_parameter)

                        self.parameter_mutation_space.current_mutate_var["status"] = True
                        self.parameter_mutation_space.current_mutate_var["packet"] = packet_name
                        self.parameter_mutation_space.current_mutate_var["parameter"] = radamsa_parameter
                        self.parameter_mutation_space.current_mutate_var["original_value"] = original_value
                        self.parameter_mutation_space.current_mutate_var["mutated_value"] = mutated_value
                    else:
                        select_parameter_num = random.choice([random.randint(2, 5), random.randint(6, 20)])
                        radamsa_parameters = self.parameter_mutation_space.select_random_parameters(packet_name, select_parameter_num)

                        self.parameter_mutation_space.current_mutate_var["status"] = True
                        self.parameter_mutation_space.current_mutate_var["packet"] = packet_name
                        self.parameter_mutation_space.current_mutate_var["parameter"] = radamsa_parameters

                        # try:
                        for para in radamsa_parameters:
                            mutator.mutate_parameter_by_radamsa(parameter_dict, para)
                        # mutator.mutate_parameter_by_radamsa(parameter_dict, radamsa_parameter)
                except Exception as e:
                    # Parameter mutation must never terminate a long real run.
                    self.parameter_mutation_space.current_mutate_var["event"] = -1
                    self.log_event(
                        "parameter_mutation_error",
                        packet=packet_name,
                        error=repr(e),
                        mutate_var=self.parameter_mutation_space.current_mutate_var,
                        seed=parameter_dict,
                    )
        return None

    def _coerce_int(self, value, default=0, minimum=None, maximum=None):
        if isinstance(value, list):
            try:
                value = int("".join(str(x) for x in value), 16)
            except Exception:
                value = default
        elif isinstance(value, bytes):
            try:
                value = int(value.hex(), 16)
            except Exception:
                value = default
        elif isinstance(value, str):
            try:
                value = int(value, 0)
            except Exception:
                try:
                    value = int(value.encode("utf-8", errors="ignore").hex()[:8] or "0", 16)
                except Exception:
                    value = default
        elif value is None:
            value = default
        else:
            try:
                value = int(value)
            except Exception:
                value = default
        if minimum is not None:
            value = max(minimum, value)
        if maximum is not None:
            value = min(maximum, value)
        return value

    def _coerce_bit(self, value, default=0):
        return self._coerce_int(value, default=default, minimum=0, maximum=1) & 1

    WIRE_FLAG_PATCH_FIELDS = {
        "CONNECT": {
            "UsernameFlag", "PasswordFlag", "WillretainFlag",
            "WillFlag", "CleanStart", "Reserved", "Willqos",
        },
        "PUBLISH": {"Dup", "Qos", "Retain"},
        "SUBSCRIBE": {"Qos", "NoLocal", "RetainAsPublished", "RetainHandling"},
        "UNSUBSCRIBE": {"Qos"},
    }

    def _derive_wire_byte(self, value):
        """Map any Radamsa output to one byte for post-encode wire patching."""
        if value is None:
            return 0xff
        if isinstance(value, bool):
            return int(value) & 0xff
        if isinstance(value, int):
            return value & 0xff
        if isinstance(value, bytes):
            return value[0] if value else 0xff
        if isinstance(value, (list, tuple, dict)):
            value = json.dumps(value, default=str, ensure_ascii=False)
        if isinstance(value, str):
            stripped = value.strip()
            if stripped:
                try:
                    return int(stripped, 0) & 0xff
                except Exception:
                    pass
            encoded = value.encode("utf-8", errors="ignore")
            return encoded[0] if encoded else 0xff
        try:
            return int(value) & 0xff
        except Exception:
            encoded = str(value).encode("utf-8", errors="ignore")
            return encoded[0] if encoded else 0xff

    def _replace_hex_byte(self, packet_hex, byte_offset, byte_value):
        packet_hex = str(packet_hex)
        hex_offset = byte_offset * 2
        if byte_offset < 0 or hex_offset + 2 > len(packet_hex):
            return packet_hex, None
        old_byte = packet_hex[hex_offset:hex_offset + 2]
        new_byte = f"{byte_value & 0xff:02x}"
        return packet_hex[:hex_offset] + new_byte + packet_hex[hex_offset + 2:], old_byte

    def _mqtt_fixed_header_len_from_hex(self, packet_hex):
        """Return fixed header size in bytes (type byte + Remaining Length)."""
        try:
            data_len = len(packet_hex) // 2
            offset = 1
            for _ in range(4):
                if offset >= data_len:
                    return None
                byte_value = int(packet_hex[offset * 2: offset * 2 + 2], 16)
                offset += 1
                if byte_value & 0x80 == 0:
                    return offset
        except Exception:
            return None
        return None

    def _read_mqtt_varint(self, packet_hex, byte_offset):
        multiplier = 1
        value = 0
        offset = byte_offset
        for _ in range(4):
            if offset * 2 + 2 > len(packet_hex):
                return None, None
            encoded_byte = int(packet_hex[offset * 2: offset * 2 + 2], 16)
            value += (encoded_byte & 127) * multiplier
            offset += 1
            if encoded_byte & 128 == 0:
                return value, offset - byte_offset
            multiplier *= 128
        return None, None

    def _first_subscribe_options_offset(self, packet_hex):
        """Return byte offset of the first SUBSCRIBE subscription options byte."""
        fixed_header_len = self._mqtt_fixed_header_len_from_hex(packet_hex)
        if fixed_header_len is None:
            return None
        # SUBSCRIBE variable header: Packet Identifier (2) + Properties.
        prop_len_offset = fixed_header_len + 2
        prop_len, prop_len_bytes = self._read_mqtt_varint(packet_hex, prop_len_offset)
        if prop_len is None:
            return None
        payload_offset = prop_len_offset + prop_len_bytes + prop_len
        if payload_offset * 2 + 4 > len(packet_hex):
            return None
        try:
            topic_len = int(packet_hex[payload_offset * 2: payload_offset * 2 + 4], 16)
        except Exception:
            return None
        options_offset = payload_offset + 2 + topic_len
        if options_offset * 2 + 2 > len(packet_hex):
            return None
        return options_offset

    def apply_wire_flag_mutation(self, packet_hex, packet_name):
        """Patch encoded packet hex when a logical flag field was mutated.

        The packet encoders require sanitized values to remain stable.  For
        flag-like fields, however, sanitization hides invalid non-0/1 Radamsa
        outputs from the broker.  This method keeps the stable encoded packet
        and then injects the raw mutation into the containing wire byte.
        """
        mutate_var = self.parameter_mutation_space.current_mutate_var
        if not mutate_var.get("status"):
            return packet_hex
        parameter_name = mutate_var.get("parameter")
        if not isinstance(parameter_name, str):
            return packet_hex
        if parameter_name not in self.WIRE_FLAG_PATCH_FIELDS.get(packet_name, set()):
            return packet_hex

        raw_byte = self._derive_wire_byte(mutate_var.get("mutated_value"))
        patch_kind = None
        byte_offset = None
        patched_byte = raw_byte

        if packet_name == "CONNECT":
            fixed_header_len = self._mqtt_fixed_header_len_from_hex(packet_hex)
            if fixed_header_len is None:
                return packet_hex
            # Protocol Name (2+4) + Protocol Level (1) => Connect Flags byte.
            byte_offset = fixed_header_len + 7
            patch_kind = "connect_flags"
        elif packet_name == "PUBLISH":
            byte_offset = 0
            # Keep packet type nibble as PUBLISH; fuzz DUP/QoS/RETAIN nibble.
            patched_byte = 0x30 | (raw_byte & 0x0f)
            patch_kind = "publish_fixed_header_flags"
        elif packet_name == "SUBSCRIBE":
            byte_offset = self._first_subscribe_options_offset(packet_hex)
            if byte_offset is None:
                return packet_hex
            patched_byte = raw_byte
            patch_kind = "subscribe_options"
        elif packet_name == "UNSUBSCRIBE":
            byte_offset = 0
            # Keep packet type nibble as UNSUBSCRIBE; fuzz required low nibble.
            patched_byte = 0xa0 | (raw_byte & 0x0f)
            patch_kind = "unsubscribe_fixed_header_flags"
        else:
            return packet_hex

        patched_packet, old_byte = self._replace_hex_byte(packet_hex, byte_offset, patched_byte)
        if old_byte is None:
            return packet_hex

        patch_info = {
            "kind": patch_kind,
            "packet": packet_name,
            "parameter": parameter_name,
            "byte_offset": byte_offset,
            "old_byte": old_byte,
            "patched_byte": f"{patched_byte & 0xff:02x}",
            "raw_byte": f"{raw_byte & 0xff:02x}",
            "raw_value": mutate_var.get("mutated_value"),
        }
        mutate_var["wire_patch"] = patch_info
        self.parameter_mutation_space._record_stat(packet_name, parameter_name, "wire_patched")
        if config["mutation-settings"].get("log_wire_flag_patch", False):
            self.log_event("wire_flag_patch", **patch_info)
        return patched_packet

    def apply_constraint_wire_values(self, packet_hex, packet_name, parameter_dict):
        """Materialize modeled fixed-header fields that packet coders hard-code."""
        if not isinstance(parameter_dict, dict):
            return packet_hex
        if "Reserved_Bits" in parameter_dict:
            value = parameter_dict["Reserved_Bits"]
            if isinstance(value, (list, tuple)):
                try:
                    nibble = int("".join(str(int(bit) & 1) for bit in value[-4:]), 2)
                except (TypeError, ValueError):
                    nibble = self._derive_wire_byte(value) & 0x0f
            else:
                nibble = self._coerce_int(value, default=0) & 0x0f
            if packet_name in {
                    "CONNECT", "PUBREL", "SUBSCRIBE", "UNSUBSCRIBE",
                    "PINGREQ", "DISCONNECT", "AUTH"}:
                first_byte = int(packet_hex[:2], 16)
                packet_hex = "{:02x}".format((first_byte & 0xf0) | nibble) + packet_hex[2:]
        if packet_name == "SUBSCRIBE" and "Subscription_Options_Reserved_Bits" in parameter_dict:
            value = parameter_dict["Subscription_Options_Reserved_Bits"]
            if isinstance(value, (list, tuple)):
                try:
                    reserved = int("".join(str(int(bit) & 1) for bit in value[-2:]), 2)
                except (TypeError, ValueError):
                    reserved = self._derive_wire_byte(value) & 0x03
            else:
                reserved = self._coerce_int(value, default=0) & 0x03
            offset = self._first_subscribe_options_offset(packet_hex)
            if offset is not None:
                old = int(packet_hex[offset * 2:offset * 2 + 2], 16)
                packet_hex, _ = self._replace_hex_byte(
                    packet_hex, offset, (old & 0x3f) | (reserved << 6))
        return packet_hex

    def _coerce_string(self, value, default="", max_len=512, allow_empty=True):
        if value is None:
            value = default
        if isinstance(value, (dict, list, tuple)):
            value = json.dumps(value, default=str, ensure_ascii=False)
        elif not isinstance(value, str):
            value = str(value)
        value = value.encode("utf-8", errors="ignore").decode("utf-8", errors="ignore")
        if not allow_empty and value == "":
            value = default or "x"
        encoded = value.encode("utf-8")
        if len(encoded) > max_len:
            value = encoded[:max_len].decode("utf-8", errors="ignore")
        return value

    def _coerce_packet_identifier(self, value, allow_zero=False):
        if isinstance(value, list):
            parts = []
            for item in value[:2]:
                try:
                    if isinstance(item, int):
                        parts.append(f"{item & 0xff:02x}")
                    else:
                        number = int(str(item), 16)
                        parts.append(f"{number & 0xff:02x}")
                except Exception:
                    parts.append(f"{random.getrandbits(8):02x}")
            while len(parts) < 2:
                parts.append(f"{random.getrandbits(8):02x}")
            if parts == ["00", "00"] and not allow_zero:
                parts = ["00", "01"]
            return parts
        minimum = 0 if allow_zero else 1
        number = self._coerce_int(
            value, default=random.randint(max(1, minimum), 65535),
            minimum=minimum, maximum=65535)
        return [f"{(number >> 8) & 0xff:02x}", f"{number & 0xff:02x}"]

    @staticmethod
    def _mutation_constraint(mutation_context):
        if not isinstance(mutation_context, dict):
            return {}
        constraint = mutation_context.get("constraint")
        return constraint if isinstance(constraint, dict) else {}

    def _is_mutation_target(self, mutation_context, parameter_name, property_name=None):
        constraint = self._mutation_constraint(mutation_context)
        modeled_name = constraint.get("ParameterName")
        aliases = {
            "Properties": "Property",
            "WillProperties": "WillProperty",
        }
        if modeled_name != parameter_name and aliases.get(modeled_name) != parameter_name:
            return False
        return property_name is None or constraint.get("Property") == property_name

    def _is_property_collection_target(self, mutation_context):
        return self._mutation_constraint(mutation_context).get("ParameterName") in {
            "Properties", "WillProperties", "Packet_Length",
        }

    def _normalize_property_name(self, name):
        if name == "Maximum_Qos":
            return "Maximum_QoS"
        if name == "Server_Keepalive":
            return "Server_Keep_Alive"
        return name

    def _sanitize_property_value(self, name, value, mutation_context=None):
        name = self._normalize_property_name(name)
        intentional = self._is_mutation_target(mutation_context, name)
        if value == "gen_by_generator":
            return value
        if name in self.ONE_BYTE_PROPERTIES:
            max_value = 255 if intentional else (2 if name == "Maximum_QoS" else 1)
            return self._coerce_int(value, default=0, minimum=0, maximum=max_value)
        if name in self.TWO_BYTE_PROPERTIES:
            minimum = 0 if intentional else (1 if name in {"Receive_Maximum", "Topic_Alias"} else 0)
            return self._coerce_int(value, default=minimum, minimum=minimum, maximum=65535)
        if name in self.FOUR_BYTE_PROPERTIES:
            minimum = 1 if name == "Maximum_Packet_Size" else 0
            return self._coerce_int(value, default=minimum, minimum=minimum, maximum=0xffffffff)
        if name == "Subscription_Identifier":
            return self._coerce_int(value, default=1, minimum=1, maximum=268435455)
        if name == "User_Property":
            if isinstance(value, dict):
                clean = {}
                collection_target = self._is_property_collection_target(mutation_context)
                item_limit = 32 if collection_target else 8
                key_limit = 65536 if collection_target else 64
                value_limit = 65536 if collection_target else 256
                for k, v in list(value.items())[:item_limit]:
                    clean[self._coerce_string(k, "k", key_limit, allow_empty=False)] = \
                        self._coerce_string(v, "v", value_limit, allow_empty=True)
                return clean or {"k": "v"}
            value = self._coerce_string(value, "", 256, allow_empty=True)
            if value == "":
                return None
            return {"k": value}
        if name in {
            "Content_Type", "Response_Topic", "Assigned_Client_Identifier",
            "Authentication_Method", "Authentication_Data", "Response_Information",
            "Server_Reference", "Reason_String", "Correlation_Data"
        }:
            limit = 65536 if self._is_mutation_target(
                mutation_context, name, "Length") else 512
            return self._coerce_string(value, "", limit, allow_empty=True)
        return value

    def _sanitize_properties(self, properties, mutation_context=None):
        if not isinstance(properties, dict):
            return {}
        clean = {}
        for raw_name, value in list(properties.items())[:32]:
            name = self._normalize_property_name(str(raw_name))
            if name in self.PROPERTY_NAMES:
                if value is None:
                    continue
                if value == "" and not self._is_mutation_target(mutation_context, name):
                    continue
                sanitized_value = self._sanitize_property_value(name, value, mutation_context)
                if sanitized_value is None:
                    continue
                clean[name] = sanitized_value
        return clean

    def _move_top_level_properties(self, parameter_dict, target="Property", mutation_context=None):
        if target not in parameter_dict or not isinstance(parameter_dict.get(target), dict):
            parameter_dict[target] = {}
        for raw_name in list(parameter_dict.keys()):
            name = self._normalize_property_name(str(raw_name))
            if name in self.PROPERTY_NAMES and raw_name not in {"Property", "WillProperty"}:
                value = parameter_dict.pop(raw_name)
                if value in [None, ""] and not self._is_mutation_target(mutation_context, name):
                    parameter_dict[target].pop(name, None)
                else:
                    parameter_dict[target][name] = self._sanitize_property_value(
                        name, value, mutation_context)

    def _constraint_targets_empty_client_id(self, constraint):
        try:
            info = constraint.get("PacketInfo", {})
            return (
                info.get("PacketName") == "CONNECT"
                and info.get("ParameterName") == "ClientId"
                and info.get("Property") == "Length"
                and info.get("Constraint") == ["=", 0]
            )
        except Exception:
            return False

    def sanitize_packet_parameters(self, packet_name, parameter_dict, constraint=None,
                                   mutation_context=None):
        """Normalize mutated parameters so encoders remain stable.

        The fuzzer still sends malformed protocol values (e.g. invalid reason
        codes or rejected CONNECTs), but Python-side data types/lengths are kept
        within ranges that the packet coder can encode quickly and safely.
        """
        if parameter_dict is None:
            parameter_dict = {}
        if not isinstance(parameter_dict, dict):
            parameter_dict = {}

        parameter_dict.setdefault("Property", {})
        parameter_dict["Property"] = self._sanitize_properties(
            parameter_dict.get("Property", {}), mutation_context)
        if packet_name == "CONNECT":
            parameter_dict.setdefault("WillProperty", {})
            parameter_dict["WillProperty"] = self._sanitize_properties(
                parameter_dict.get("WillProperty", {}), mutation_context)
            self._move_top_level_properties(parameter_dict, "Property", mutation_context)
        else:
            self._move_top_level_properties(parameter_dict, "Property", mutation_context)

        if mutation_context:
            parameter_dict["__constraint_mutation__"] = copy.deepcopy(mutation_context)

        if packet_name == "CONNECT":
            parameter_dict["UsernameFlag"] = self._coerce_bit(parameter_dict.get("UsernameFlag", 1), 1)
            parameter_dict["PasswordFlag"] = self._coerce_bit(parameter_dict.get("PasswordFlag", 1), 1)
            parameter_dict["WillFlag"] = self._coerce_bit(parameter_dict.get("WillFlag", 0), 0)
            parameter_dict["WillretainFlag"] = self._coerce_bit(parameter_dict.get("WillretainFlag", 0), 0)
            parameter_dict["CleanStart"] = self._coerce_bit(parameter_dict.get("CleanStart", 1), 1)
            parameter_dict["Reserved"] = self._coerce_bit(parameter_dict.get("Reserved", 0), 0)
            # Two-bit field.  3 is intentionally allowed to exercise the
            # invalid Will QoS value without breaking binary string assembly.
            parameter_dict["Willqos"] = self._coerce_int(parameter_dict.get("Willqos", 0), 0, 0, 3)

            allow_empty_client_id = self._constraint_targets_empty_client_id(constraint) or (
                self._is_mutation_target(mutation_context, "ClientId", "Length")
                and parameter_dict.get("ClientId") == ""
            )
            client_id_status_target = self._is_mutation_target(
                mutation_context, "ClientId", "Status")
            if client_id_status_target and parameter_dict.get("ClientId") is None:
                parameter_dict["ClientId"] = None
            else:
                parameter_dict["ClientId"] = self._coerce_string(
                    parameter_dict.get("ClientId", self.Socket_Var.get("ClientId") or self.generate_mqtt_id("ClientId")),
                    default="" if allow_empty_client_id else (self.Socket_Var.get("ClientId") or self.generate_mqtt_id("ClientId")),
                    max_len=65536 if self._is_mutation_target(mutation_context, "ClientId", "Length") else 128,
                    allow_empty=allow_empty_client_id,
                )
            if not allow_empty_client_id and parameter_dict["ClientId"] == "":
                parameter_dict["ClientId"] = self.Socket_Var.get("ClientId") or self.generate_mqtt_id("ClientId")

            username_status_target = self._is_mutation_target(
                mutation_context, "Username", "Status")
            if username_status_target and parameter_dict.get("Username") is None:
                parameter_dict["Username"] = None
            elif parameter_dict["UsernameFlag"] == 1:
                parameter_dict["Username"] = self._coerce_string(
                    parameter_dict.get("Username", config["sut-info"].get("user", "test1")),
                    config["sut-info"].get("user", "test1"), 256, allow_empty=False)
            else:
                parameter_dict["Username"] = self._coerce_string(parameter_dict.get("Username", ""), "", 256)
            password_status_target = self._is_mutation_target(
                mutation_context, "Password", "Status")
            if password_status_target and parameter_dict.get("Password") is None:
                parameter_dict["Password"] = None
            elif parameter_dict["PasswordFlag"] == 1:
                parameter_dict["Password"] = self._coerce_string(
                    parameter_dict.get("Password", config["sut-info"].get("password", "testpassword")),
                    config["sut-info"].get("password", "testpassword"), 256, allow_empty=False)
            else:
                parameter_dict["Password"] = self._coerce_string(parameter_dict.get("Password", ""), "", 256)

            if parameter_dict["WillFlag"] == 1:
                for field, default, max_len in [
                    ("WillTopic", "will/topic", 65536),
                    ("WillPayload", "will", 65535),
                ]:
                    if self._is_mutation_target(mutation_context, field, "Status") and parameter_dict.get(field) is None:
                        parameter_dict[field] = None
                    else:
                        parameter_dict[field] = self._coerce_string(
                            parameter_dict.get(field, default), default, max_len,
                            allow_empty=self._is_mutation_target(
                                mutation_context, field, "Length"))
            else:
                parameter_dict["WillTopic"] = self._coerce_string(parameter_dict.get("WillTopic", ""), "", 256)
                parameter_dict["WillPayload"] = self._coerce_string(parameter_dict.get("WillPayload", ""), "", 1024)
                if not self._is_mutation_target(mutation_context, "Willqos"):
                    parameter_dict["Willqos"] = 0
                if not self._is_mutation_target(mutation_context, "WillretainFlag"):
                    parameter_dict["WillretainFlag"] = 0

        elif packet_name == "PUBLISH":
            if self._is_mutation_target(mutation_context, "Topic", "Status") and \
                    parameter_dict.get("Topic") is None:
                parameter_dict["Topic"] = None
            else:
                parameter_dict["Topic"] = self._coerce_string(
                    parameter_dict.get("Topic", "mqspec/topic"),
                    "mqspec/topic", 65536, allow_empty=True)
            parameter_dict["Msg"] = self._coerce_string(parameter_dict.get("Msg", "payload"),
                                                        "payload", 4096, allow_empty=True)
            qos_max = 3 if self._is_mutation_target(mutation_context, "Qos") else 2
            parameter_dict["Qos"] = self._coerce_int(parameter_dict.get("Qos", self.Phase_State_Var.get("Qos", 0)),
                                                     0, 0, qos_max)
            for bit_field in ["Retain", "Dup"]:
                if self._is_mutation_target(mutation_context, bit_field):
                    parameter_dict[bit_field] = self._coerce_int(
                        parameter_dict.get(bit_field, 0), 0) & 1
                else:
                    parameter_dict[bit_field] = self._coerce_bit(
                        parameter_dict.get(bit_field, 0), 0)
            if self._is_mutation_target(
                    mutation_context, "Packet_Identifier", "Status") and \
                    parameter_dict.get("Packet_Identifier") is None:
                parameter_dict["Packet_Identifier"] = None
            else:
                parameter_dict["Packet_Identifier"] = self._coerce_packet_identifier(
                    parameter_dict.get("Packet_Identifier", self.Phase_State_Var.get("Packet_Identifier")),
                    allow_zero=self._is_mutation_target(mutation_context, "Packet_Identifier"))

        elif packet_name == "SUBSCRIBE":
            parameter_dict["Topic"] = self._coerce_string(parameter_dict.get("Topic", "mqspec/topic"),
                                                          "mqspec/topic", 65536,
                                                          allow_empty=self._is_mutation_target(mutation_context, "Topic", "Length"))
            parameter_dict["Qos"] = self._coerce_int(parameter_dict.get("Qos", self.Phase_State_Var.get("Qos", 0)),
                                                     0, 0, 2)
            topic_min = 0 if self._is_mutation_target(mutation_context, "TopicNums") else 1
            parameter_dict["TopicNums"] = self._coerce_int(parameter_dict.get("TopicNums", 1), 1, topic_min, 32)
            parameter_dict["NoLocal"] = self._coerce_bit(parameter_dict.get("NoLocal", 0), 0)
            parameter_dict["RetainAsPublished"] = self._coerce_bit(parameter_dict.get("RetainAsPublished", 0), 0)
            parameter_dict["RetainHandling"] = self._coerce_int(parameter_dict.get("RetainHandling", 0), 0, 0, 2)
            parameter_dict["Packet_Identifier"] = self._coerce_packet_identifier(
                parameter_dict.get("Packet_Identifier", self.Phase_State_Var.get("Packet_Identifier")),
                allow_zero=self._is_mutation_target(mutation_context, "Packet_Identifier"))

        elif packet_name == "UNSUBSCRIBE":
            parameter_dict["Topic"] = self._coerce_string(parameter_dict.get("Topic", "mqspec/topic"),
                                                          "mqspec/topic", 65536,
                                                          allow_empty=self._is_mutation_target(mutation_context, "Topic", "Length"))
            parameter_dict["Qos"] = self._coerce_int(parameter_dict.get("Qos", self.Phase_State_Var.get("Qos", 0)),
                                                     0, 0, 2)
            topic_min = 0 if self._is_mutation_target(mutation_context, "TopicNums") else 1
            parameter_dict["TopicNums"] = self._coerce_int(parameter_dict.get("TopicNums", 1), 1, topic_min, 32)
            parameter_dict["Packet_Identifier"] = self._coerce_packet_identifier(
                parameter_dict.get("Packet_Identifier", self.Phase_State_Var.get("Packet_Identifier")),
                allow_zero=self._is_mutation_target(mutation_context, "Packet_Identifier"))

        elif packet_name == "PUBREL":
            parameter_dict["Packet_Identifier"] = self._coerce_packet_identifier(
                parameter_dict.get("Packet_Identifier", self.Phase_State_Var.get("Packet_Identifier")),
                allow_zero=self._is_mutation_target(mutation_context, "Packet_Identifier"))
            if self._is_mutation_target(mutation_context, "Reason_Code", "Status") and \
                    parameter_dict.get("Reason_Code") is None:
                parameter_dict["Reason_Code"] = None
            else:
                parameter_dict["Reason_Code"] = self._coerce_int(
                    parameter_dict.get("Reason_Code", 0), 0, 0, 255)

        elif packet_name in ["DISCONNECT", "AUTH"]:
            if self._is_mutation_target(mutation_context, "Reason_Code", "Status") and \
                    parameter_dict.get("Reason_Code") is None:
                parameter_dict["Reason_Code"] = None
            else:
                parameter_dict["Reason_Code"] = self._coerce_int(
                    parameter_dict.get("Reason_Code", 0), 0, 0, 255)

        return parameter_dict


    def generate_mqtt_id(self, id_name):
        """
        生成不重复的 MQTT ClientID和Packet_Identifier

        Returns:
            str: 不重复的 ID
        """
        # 定义生成 ClientID 的长度
        id_length = 12

        while True:
            if id_name == "Packet_Identifier":
                packet_id = toBinaryData(None, 2, True)
                # if packet_id not in self.packet_identifier_list:
                #     self.packet_identifier_list.append(packet_id)
                return packet_id
            elif id_name == "ClientId":
                client_id = ''.join(random.choices(string.ascii_letters + string.digits, k=id_length))
                return client_id
                # if client_id not in self.client_id_list:
                #     self.client_id_list.append(client_id)
                #     return client_id

    def sequence_parameter_replace(self, parameter_dict, constraint, negate=False):
        """
        根据约束条件替换参数
        """
        replacer = Sequence_Operator(self.Phase_State_Var)
        if negate:
            replacer.mutate_data_to_template(constraint, parameter_dict)
        else:
            replacer.replace_compliance_data_to_templeate(constraint, parameter_dict)
        # TODO: Debug!!!
        # try:
        #     replacer.replace_compliance_data_to_templeate(constraint, parameter_dict)
        # except Exception as e:
        #     print(e)
        #     print("line 535")
        #     exit()

    @staticmethod
    def _packet_identifier_value(value):
        if isinstance(value, (list, tuple)):
            try:
                return int("".join(str(part) for part in value), 16)
            except (TypeError, ValueError):
                return 0
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    def _track_outbound_packet_identifier(self, packet_name, parameter_dict):
        if packet_name not in {"PUBLISH", "PUBREL", "SUBSCRIBE", "UNSUBSCRIBE"}:
            return
        if packet_name == "PUBLISH" and self._qos_to_int(parameter_dict.get("Qos"), 0) <= 0:
            return
        identifier = self._packet_identifier_value(parameter_dict.get("Packet_Identifier"))
        if identifier:
            self.Phase_State_Var.setdefault(
                "In_Flight_Packet_Identifiers", set()).add(identifier)
            if packet_name == "PUBLISH" and identifier in self.Phase_State_Var.get(
                    "Completed_QoS2_Packet_Identifiers", set()):
                self.Phase_State_Var.setdefault(
                    "New_Process_Packet_Identifiers", set()).add(identifier)
                self.Phase_State_Var["Completed_QoS2_Packet_Identifiers"].discard(identifier)
            if packet_name == "PUBLISH":
                self.Phase_State_Var.setdefault(
                    "Unacknowledged_PUBLISH_Identifiers", set()).add(identifier)
            elif packet_name == "PUBREL":
                self.Phase_State_Var.setdefault(
                    "Unacknowledged_PUBREL_Identifiers", set()).add(identifier)

    @func_set_timeout(10)
    def gain_packet(self, constraint=None, response_constraint=None, generate_mode=False):
        # if self.sequence_mutate_flag:
        # 根据参数进行修改或变异
        if generate_mode is False:
            mutation_context = None
            if constraint["Mode"] == "compliance":
                packet_name = constraint["PacketInfo"]
                if packet_name in ["C_AUTH", "S_AUTH"]:
                    packet_name = "AUTH"
                parameter_dict = self.select_seed(packet_name)
                mutation_context = self.parameter_mutator(parameter_dict, packet_name)
            else:
                sequence_negate = (
                    constraint.get("PacketInfo", {}).get("Mutation") == "NEGATE"
                    and random.random() < config["mutation-settings"]["sequence_mutation_rate"]
                )
                packet_info = constraint.get("PacketInfo", {})
                packet_variants = packet_info.get("PacketVariants", []) \
                    if isinstance(packet_info, dict) else []
                if packet_variants:
                    constraint = copy.deepcopy(constraint)
                    packet_info = constraint["PacketInfo"]
                    selected_packet = random.choice(packet_variants)
                    packet_info["PacketName"] = selected_packet
                    masks = packet_info.get("PacketSpecificMasks", {})
                    if selected_packet in masks and \
                            packet_info.get("ParameterName") == "Reserved_Bits":
                        packet_info["Constraint"] = [
                            packet_info.get("Constraint", ["!="])[0],
                            copy.deepcopy(masks[selected_packet]),
                        ]
                if "ParameterName" not in constraint["PacketInfo"]:
                    packet_name = constraint["PacketInfo"]["PacketName"]
                    if packet_name in ["C_AUTH", "S_AUTH"]:
                        packet_name = "AUTH"
                    parameter_dict = self.select_seed(packet_name)
                # 这里进行序列变异
                elif response_constraint is not None and \
                        isinstance(response_constraint.get("PacketInfo"), dict) and \
                        response_constraint["PacketInfo"].get("Action") == "CCASP":
                    packet_name = constraint["PacketInfo"]["PacketName"]
                    packet_index_violation = (
                        sequence_negate
                        and constraint["PacketInfo"].get("PacketIndex") == 0
                        and packet_name == "CONNECT"
                    )
                    if packet_index_violation:
                        packet_name = random.choice([
                            "PUBLISH", "PUBREL", "SUBSCRIBE", "UNSUBSCRIBE",
                            "PINGREQ", "DISCONNECT", "AUTH",
                        ])
                    if packet_name in ["C_AUTH", "S_AUTH"]:
                        packet_name = "AUTH"
                    parameter_dict = self.select_seed(packet_name, constraint)
                    if not packet_index_violation:
                        self.sequence_parameter_replace(
                            parameter_dict, constraint, negate=sequence_negate)
                    mutation_context = {
                        "kind": "sequence_constraint",
                        "packet": packet_name,
                        "constraint": copy.deepcopy(constraint["PacketInfo"]),
                    }
                    # self.sequence_mutator(parameter_dict, constraint)
                else:
                    packet_name = constraint["PacketInfo"]["PacketName"]
                    packet_index_violation = (
                        sequence_negate
                        and constraint["PacketInfo"].get("PacketIndex") == 0
                        and packet_name == "CONNECT"
                    )
                    if packet_index_violation:
                        packet_name = random.choice([
                            "PUBLISH", "PUBREL", "SUBSCRIBE", "UNSUBSCRIBE",
                            "PINGREQ", "DISCONNECT", "AUTH",
                        ])
                    if packet_name in ["C_AUTH", "S_AUTH"]:
                        packet_name = "AUTH"
                    parameter_dict = self.select_seed(packet_name)
                    # 根据约束条件进行变异
                    # self.sequence_mutator(parameter_dict, constraint)
                    if not packet_index_violation:
                        self.sequence_parameter_replace(
                            parameter_dict, constraint, negate=sequence_negate)
                    mutation_context = {
                        "kind": "sequence_constraint",
                        "packet": packet_name,
                        "constraint": copy.deepcopy(constraint["PacketInfo"]),
                    }
            # else:
            #     # 这里进行参数变异
            #     packet_name = constraint["PacketInfo"]
            #     parameter_dict = self.select_seed(packet_name)
            #     # 进行参数约束变异或Radamsa变异
            #     self.parameter_mutator(parameter_dict, packet_name)
            #
            # if packet_name == "DISCONNECT" and self.terminal_fuzzing_flag is False:
            #     pass

            ### 这里开始处理关于parameter的额外规定
            parameter_dict = self.sanitize_packet_parameters(
                packet_name, parameter_dict, constraint,
                mutation_context=mutation_context)
            # 删除parameter_dict中长度为0的字段
            # parameter_dict = {k: v for k, v in parameter_dict.items() if v}
            para_list = ["ClientId", "Topic", "WillTopic", "WillPayload", "Msg", "Property", "WillProperty"]   # 白名单，与种子列表有关，请谨慎添加种子列表中没有的字段
            for key in list(parameter_dict.keys()):
                if key in para_list:
                    continue
                v = parameter_dict[key]
                if isinstance(v, (str, dict)) and len(v) == 0:
                    del parameter_dict[key]
            # if response_constraint is not None:

            # 检查TopicNum，避免python无法处理过多的topicnum
            if "TopicNums" in parameter_dict and parameter_dict["TopicNums"] > 1000000:
                parameter_dict["TopicNums"] = 1000000

            self.Phase_State_Var["Pkt_Parameter_Dict"].update({packet_name: parameter_dict})
            self.Phase_State_Var.setdefault("Packet_History", {}).setdefault(
                packet_name, []).append(copy.deepcopy(parameter_dict))
            self._track_outbound_packet_identifier(packet_name, parameter_dict)

            # pprint(f"packetname: {packet_name} \n parameter_dict:\n{parameter_dict}")
            if parameter_dict is None:
                exit(f"gain_packet in gain_packet error: \n packet_name: {packet_name} \n constraint: {constraint} \n")

            self.current_seed_template = parameter_dict

            # pprint(parameter_dict)

            # 生成数据包
            # try:
            if packet_name == "CONNECT":
                pkt = connect.Connect("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                # pkt = connect.Connect("state_fuzz", parameter_dict, protocol_version=3).toString()
            elif packet_name == "PUBLISH":
                pkt = publish.Publish("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                # pkt = publish.Publish("state_fuzz", parameter_dict, protocol_version=3).toString()
            elif packet_name == "PUBREL":
                pkt = pubrel.Pubrel("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                # pkt = pubrel.Pubrel("state_fuzz", parameter_dict, protocol_version=3).toString()
            elif packet_name == "SUBSCRIBE":
                pkt = subscribe.Subscribe("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                # pkt = subscribe.Subscribe("state_fuzz", parameter_dict, protocol_version=3).toString()
            elif packet_name == "UNSUBSCRIBE":
                pkt = unsubscribe.Unsubscribe("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
            elif packet_name == "PINGREQ":
                pkt = pingreq.Pingreq().toString()
            elif packet_name == "DISCONNECT":
                pkt = disconnect.Disconnect("state_fuzz", parameter_dict, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
            elif packet_name == "AUTH":
                pkt = auth.Auth("state_fuzz", parameter_dict,
                                protocol_version=self.Socket_Var["MQTT_Version"]).toString()
            else:
                raise ValueError("Invalid Packet Name")
            # except Exception as e:
            #     # 这个是输出错误的具体原因
            #     print(e)  # 输出：division by zero
            #     print(self.parameter_mutation_space.current_mutate_var)
            #     # print(radamsa_parameter)
            #     print(parameter_dict)
            #     print(
            #         sys.exc_info())  # 输出：(<class 'ZeroDivisionError'>, ZeroDivisionError('division by zero'), <traceback object at 0x000001A1A7B03380>)
            #     # 以下两步都是输出错误的具体位置，报错行号位置在第几行
            #     print('\n', '>>>' * 20)
            #     print(traceback.print_exc())
            #     print('\n', '>>>' * 20)
            #     print(traceback.format_exc())
            #     exit()

            if self.Fuzzing_Var.radamsa_fuzz_flag is True:
                # 对整个数据包进行Radamsa变异，然后终止Fuzz
                mutator = Mutation_Operator()
                pkt = mutator.radamsa_fuzz(pkt)

            if parameter_dict.get("__packet_status_constraint__") == "ERROR" and len(pkt) >= 4:
                # A modeled whole-packet ERROR must be malformed by
                # construction.  Dropping one encoded byte leaves the MQTT
                # Remaining Length unchanged and guarantees a wire mismatch.
                pkt = pkt[:-2]

            pkt = self.apply_constraint_wire_values(pkt, packet_name, parameter_dict)
            pkt = self.apply_wire_flag_mutation(pkt, packet_name)
            repeat = constraint.get("PacketInfo", {}).get("WireRepeat", 1) \
                if isinstance(constraint.get("PacketInfo"), dict) else 1
            if isinstance(repeat, int) and repeat > 1:
                pkt *= repeat
            return pkt
        else:
            if constraint is None:
                packet_name = random.choice(["CONNECT", "PUBLISH", "PUBREL", "SUBSCRIBE", "UNSUBSCRIBE", "PINGREQ",
                "DISCONNECT", "PUBACK", "PUBREC", "PUBCOMP", "SUBACK", "UNSUBACK", "PINGRESP"])
            else:
                packet_name = constraint["PacketName"]

            if packet_name == "CONNECT":
                pkt = connect.Connect("gen_fuzz", {}, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                # pkt = connect.Connect("state_fuzz", parameter_dict, protocol_version=3).toString()
            elif packet_name == "PUBLISH":
                pkt = publish.Publish("gen_fuzz", {}, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                # pkt = publish.Publish("state_fuzz", parameter_dict, protocol_version=3).toString()
            elif packet_name == "PUBREL":
                pkt = pubrel.Pubrel("gen_fuzz", {}, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                # pkt = pubrel.Pubrel("state_fuzz", parameter_dict, protocol_version=3).toString()
            elif packet_name == "SUBSCRIBE":
                pkt = subscribe.Subscribe("gen_fuzz", {}, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
                # pkt = subscribe.Subscribe("state_fuzz", parameter_dict, protocol_version=3).toString()
            elif packet_name == "UNSUBSCRIBE":
                pkt = unsubscribe.Unsubscribe("gen_fuzz", {}, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
            elif packet_name == "PINGREQ":
                pkt = pingreq.Pingreq().toString()
            elif packet_name == "DISCONNECT":
                pkt = disconnect.Disconnect("gen_fuzz", {}, protocol_version=self.Socket_Var["MQTT_Version"]).toString()
            elif packet_name == "PUBACK":
                pkt = puback.Puback().toString()
            elif packet_name == "PUBREC":
                pkt = pubrec.Pubrec().toString()
            elif packet_name == "PUBCOMP":
                pkt = pubcomp.Pubcomp().toString()
            elif packet_name == "SUBACK":
                pkt = suback.Suback().toString()
            elif packet_name == "UNSUBACK":
                pkt = unsuback.Unsuback().toString()
            elif packet_name == "PINGRESP":
                pkt = pingresp.Pingresp().toString()
            elif packet_name == "AUTH":
                pkt = auth.Auth().toString()
            elif packet_name == "CONNACK":
                pkt = connack.Connack().toString()
            else:
                raise ValueError("Invalid Packet Name")

            self.current_seed_template = {"PacketName": packet_name, "Value": pkt}

            return pkt

    def match_pkt_and_response(self, phase_obj_list):
        """
        将Phase内的数据包和响应数据包进行匹配,并且判断是否包含sequence的变异
        ret:[{QoS: [{pkt1: response1}, {pkt2: response2}, ...]}]
        """
        matched_list = []
        self.sequence_mutate_flag = False

        def normalize_constraint(constraint):
            if not constraint:
                return None
            normalized = constraint.copy()
            obj = normalized.get("Object")
            if isinstance(obj, str):
                normalized["Object"] = obj.upper()
            pkt_info = normalized.get("PacketInfo")
            if isinstance(pkt_info, dict):
                pkt_info = pkt_info.copy()
                if pkt_info.get("PacketName") in ["C_AUTH", "S_AUTH"]:
                    pkt_info["PacketName"] = "AUTH"
                normalized["PacketInfo"] = pkt_info
            elif pkt_info in ["C_AUTH", "S_AUTH"]:
                normalized["PacketInfo"] = "AUTH"
            return normalized

        for phase_list in phase_obj_list:
            for qos, trigger_obj_list in phase_list.items():
                constraints = []
                for trigger_obj in trigger_obj_list:
                    constraint = normalize_constraint(trigger_obj.get_trigger_constraint())
                    if constraint is None:
                        continue
                    if constraint.get("Mode") == "mutated":
                        self.sequence_mutate_flag = True
                    constraints.append(constraint)

                matched_pairs = []
                index = 0
                while index < len(constraints):
                    current = constraints[index]
                    current_obj = current.get("Object")

                    if current_obj == "CLIENT":
                        response_constraint = None
                        packet_info = current.get("PacketInfo", {})
                        expected_action = packet_info.get("ExpectedAction", {}) \
                            if isinstance(packet_info, dict) else {}
                        if str(expected_action.get("Object", "")).upper() == "SERVER":
                            response_constraint = {
                                "Object": "SERVER",
                                "Mode": "oracle",
                                "Qos": current.get("Qos", "Any"),
                                "PacketInfo": {"Action": expected_action.get("Action")},
                            }
                            index += 1
                        elif isinstance(packet_info, dict) and \
                                packet_info.get("Action") == "NewProcess" and \
                                packet_info.get("PacketName") == "PUBLISH":
                            response_constraint = {
                                "Object": "SERVER",
                                "Mode": "oracle",
                                "Qos": current.get("Qos", 2),
                                "PacketInfo": {
                                    "PacketName": "PUBREC",
                                    "ParameterName": "Packet_Identifier",
                                    "Property": "Relation",
                                    "Constraint": ["=", ["PUBLISH", "Packet_Identifier"]],
                                    "ProcessState": "NEW",
                                },
                            }
                            index += 1
                        elif index + 1 < len(constraints) and constraints[index + 1].get("Object") == "SERVER":
                            response_constraint = constraints[index + 1]
                            index += 2
                        else:
                            index += 1
                        matched_pairs.append([current, response_constraint])
                    elif current_obj == "SERVER":
                        # Server-only constraints describe expected broker
                        # behavior but do not correspond to a client packet to
                        # instantiate.  Leave the following client constraint
                        # for the next loop iteration.
                        index += 1
                    else:
                        raise RuntimeError(f"Unknown trigger Object in constraint: {current}")

                matched_list.append({qos: matched_pairs})

        return matched_list

    def send_and_recv(self, sock, sleep_time=0.02, delay_time=2, expect_response=True):
        """Send current packet bytes and optionally receive broker response.

        Return codes remain compatible with the old flow:
          0  send ok / response received when expected
         -1  connection closed, reset, broken pipe, or expected response timeout
          1  connection refused / broker not reachable
        """
        self.last_network_error = None
        self.last_network_closed_after_response = False
        self.Fuzzing_Var.current_response_pkt = ""
        time.sleep(sleep_time)
        try:
            sock.sendall(self.Fuzzing_Var.current_pkt_bytearray)
        except ConnectionRefusedError as exc:
            self.last_network_error = "ConnectionRefusedError"
            self.Fuzzing_Var.counter["connectionrefused"] += 1
            self.Fuzzing_Var.total_protocol_error += 1
            self.log_event("send_connection_refused", error=repr(exc))
            return 1
        except ConnectionResetError as exc:
            self.last_network_error = "ConnectionResetError"
            self.Fuzzing_Var.counter["connectionreset"] += 1
            self.Fuzzing_Var.total_protocol_error += 1
            self.log_event("send_connection_reset", error=repr(exc))
            return -1
        except BrokenPipeError as exc:
            self.last_network_error = "BrokenPipeError"
            self.Fuzzing_Var.counter["brokenpipe"] += 1
            self.Fuzzing_Var.total_protocol_error += 1
            self.log_event("send_broken_pipe", error=repr(exc))
            return -1
        except OSError as exc:
            self.last_network_error = type(exc).__name__
            self.Fuzzing_Var.total_protocol_error += 1
            self.log_event("send_os_error", error=repr(exc), packet=self.Fuzzing_Var.current_pkt_hex)
            return -1

        if not expect_response:
            self.Fuzzing_Var.dos_count = 0
            return 0

        poller = select.poll()
        poller.register(sock, select.POLLIN | select.POLLERR | select.POLLHUP)
        try:
            events = poller.poll(max(1, int(delay_time * 1000)))
        finally:
            try:
                poller.unregister(sock)
            except Exception:
                pass

        if not events:
            self.last_network_error = "ExpectedResponseTimeout"
            self.Fuzzing_Var.counter["timeout"] += 1
            self.Fuzzing_Var.dos_count += 1
            self.Fuzzing_Var.dos_tmp_pkt += self.Fuzzing_Var.current_pkt_hex
            self.Fuzzing_Var.total_protocol_error += 1
            self.log_event("expected_response_timeout", packet=self.Fuzzing_Var.current_pkt_hex)
            if config["fuzzing_setting"].get("enable_save_response_to_csv"):
                compliance_response_to_csv(self.Fuzzing_Var.fuzz_iter_count, self.Fuzzing_Var.current_pkt_bytearray,
                                           "timeout", config["compliance_response_path"])
            return -1

        chunks = []
        try:
            while True:
                ready = select.select([sock], [], [], 0)[0]
                if not ready and chunks:
                    ready = select.select(
                        [sock], [], [], min(0.02, max(0.0, delay_time)))[0]
                    if not ready:
                        break
                if not ready:
                    ready = [sock]
                recv = sock.recv(4096)
                if not recv:
                    if chunks:
                        self.last_network_closed_after_response = True
                        break
                    self.last_network_error = "ConnectionClosed"
                    self.Fuzzing_Var.counter["connectionreset"] += 1
                    self.Fuzzing_Var.total_protocol_error += 1
                    return -1
                chunks.append(recv)
                if not select.select([sock], [], [], 0)[0]:
                    break
        except socket.timeout as exc:
            if not chunks:
                self.last_network_error = "SocketTimeout"
                self.Fuzzing_Var.counter["timeout"] += 1
                self.Fuzzing_Var.total_protocol_error += 1
                self.log_event("recv_socket_timeout", error=repr(exc))
                return -1
        except ConnectionResetError as exc:
            if not chunks:
                self.last_network_error = "ConnectionResetError"
                self.Fuzzing_Var.counter["connectionreset"] += 1
                self.Fuzzing_Var.total_protocol_error += 1
                self.log_event("recv_connection_reset", error=repr(exc))
                return -1
        except OSError as exc:
            if not chunks:
                self.last_network_error = type(exc).__name__
                self.Fuzzing_Var.total_protocol_error += 1
                self.log_event("recv_os_error", error=repr(exc))
                return -1

        response_hex = binascii.hexlify(b"".join(chunks)).decode("ascii")
        self.Fuzzing_Var.current_response_pkt = response_hex
        self.log_event("response", response=response_hex[:512], response_len=len(response_hex))
        if config["fuzzing_setting"].get("enable_save_response_to_csv"):
            compliance_response_to_csv(self.Fuzzing_Var.fuzz_iter_count, self.Fuzzing_Var.current_pkt_bytearray,
                                       self.Fuzzing_Var.current_response_pkt, config["compliance_response_path"])
        self.Fuzzing_Var.dos_count = 0
        self.Fuzzing_Var.dos_tmp_pkt = ''
        return 0

    def handel_crash(self, response_code, expected_response=True, reason=None):
        proc = self.Fuzzing_Var.current_proc
        proc_status = proc.poll() if proc is not None else None
        broker_exited = proc is not None and proc_status is not None
        connection_refused = response_code == 1

        if broker_exited or connection_refused:
            fuzz_during_time = self.Fuzzing_Var.get_fuzzing_during_time()
            self.log_event(
                "broker_crash_or_unreachable",
                reason=reason,
                proc_status=proc_status,
                current_packet=self.Fuzzing_Var.current_pkt_hex,
                tokens=self.current_trigger_tokens,
            )
            self.write_run_artifact(
                "crash.log",
                json.dumps({
                    "time": datetime.datetime.now().isoformat(),
                    "duration": fuzz_during_time,
                    "reason": reason,
                    "proc_status": proc_status,
                    "packet": self.Fuzzing_Var.current_pkt_hex,
                    "round_hex": self.Fuzzing_Var.this_round_pkt_hex,
                    "tokens": self.current_trigger_tokens,
                }, default=str) + "\n",
                mode="a",
            )
            save_as_pcap(self.Fuzzing_Var.current_pkt_bytearray, config["crash_pcap_path"], fuzz_during_time)
            self.Fuzzing_Var.crash_count += 1
            self.Fuzzing_Var.dos_count = 0
            self.Fuzzing_Var.dos_tmp_pkt = ''
            try:
                self.restart_broker(reason=reason or "crash_or_unreachable")
            except Exception as exc:
                self.log_event("broker_restart_failed", error=repr(exc))
            return 1

        if expected_response and self.Fuzzing_Var.dos_count > 4:
            fuzz_during_time = self.Fuzzing_Var.get_fuzzing_during_time()
            self.log_event(
                "dos_suspected",
                reason=reason,
                dos_tmp_pkt=self.Fuzzing_Var.dos_tmp_pkt,
                tokens=self.current_trigger_tokens,
            )
            self.write_run_artifact(
                "dos.log",
                json.dumps({
                    "time": datetime.datetime.now().isoformat(),
                    "duration": fuzz_during_time,
                    "reason": reason,
                    "dos_tmp_pkt": self.Fuzzing_Var.dos_tmp_pkt,
                    "tokens": self.current_trigger_tokens,
                }, default=str) + "\n",
                mode="a",
            )
            if config.get("dos_pcap_path"):
                save_as_pcap(self.Fuzzing_Var.dos_tmp_pkt, config["dos_pcap_path"], fuzz_during_time)
            self.Fuzzing_Var.dos_count = 0
            self.Fuzzing_Var.dos_tmp_pkt = ''
            try:
                self.restart_broker(reason="dos_suspected")
            except Exception as exc:
                self.log_event("broker_restart_failed", error=repr(exc))
            return 1

        if proc is not None and self.Fuzzing_Var.total_protocol_error >= config["protect_for_overload"]:
            self.Fuzzing_Var.total_protocol_error = 0
            try:
                self.restart_broker(reason="protocol_error_threshold")
            except Exception as exc:
                self.log_event("broker_restart_failed", error=repr(exc))
            return 1
        return 0

    # @atexit.register
    def safe_exit(self):
        self.Fuzzing_Var.print_fuzzing_state_var_with_simple_ui()
        self.parameter_mutation_space.display_mutation_energy()
        if self.Fuzzing_Var.current_proc is not None:
            terminate_process(self.Fuzzing_Var.current_proc)


if __name__ == "__main__":
    # IPM = MQTT_Interprocedual()
    # IPM.build_interprocedual_model("./sequence_constraint.json")
    # construct_packet(IPM)

    # result = parse_ack_packet("323000102f646576696365732f6d652f7374616511a67b226d7367223a2022746869732069732061207061796c6f6164227d")
    # pprint(result)
    if config["fuzzing_setting"]["use_setting"] == "fuzzing_time":
        max_run_time = config["fuzzing_setting"]["fuzzing_time"]  # 单位hours
        start_time = time.time()  # 记录程序开始时间
        Fuzzer = MQSpecFuzzer()
        max_run_seconds = max_run_time * 60 * 60
        while True:
            try:
                Fuzzer.start_fuzzing()
                print(Fuzzer.unexpected_testcase)
            except FunctionTimedOut:
                pass

            if time.time() - start_time > max_run_seconds:
                exit(f"Fuzzer finished after {max_run_time} hours")
            # sleep(3)
    else:
        max_run_rounds = config["fuzzing_setting"]["fuzzing_round"]
        Fuzzer = MQSpecFuzzer()
        fuzz_count = 0
        while True:
            fuzz_count += 1
            # print(f"\n\n{i}\n\n")
            # Fuzzer.testing_traverse_ipm()
            try:
                Fuzzer.start_fuzzing()
                print(Fuzzer.unexpected_testcase)
            except FunctionTimedOut:
                pass

            if fuzz_count == max_run_rounds:
                break

    # Fuzzer.parameter_mutation_space.display_mutation_energy()
    Fuzzer.safe_exit()
