from libs.IPM_Packet import MQTT_Interprocedual
from libs.Mutation_Operator import Parameter_Operator, Mutation_Operator, Sequence_Operator, Mutation_Space
from mqtt_decoder.mqtt_decoder import MQTT_Decoder
from mqtt_coder import connect, connack, publish, puback, pubrec, pubrel, pubcomp, subscribe, suback, unsubscribe, unsuback, pingreq, pingresp, disconnect, auth
from libs.Seed_Selection import Seeds_Pool
from libs.utils import *
from libs.config import ConfigManager

import json
from pprint import pprint
try:
    from func_timeout import func_set_timeout, FunctionTimedOut
except ModuleNotFoundError:  # Offline/unit-test fallback; real fuzzing can install requirements.txt.
    class FunctionTimedOut(TimeoutError):
        pass

    def func_set_timeout(_seconds):
        def decorator(func):
            return func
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
    def __init__(self, start_broker=True):
        self.ipm_obj = MQTT_Interprocedual()
        self.ipm_obj.build_interprocedual_model("./sequence_constraint.json")
        # self.ipm_obj.generate_phase_image()
        self.seed_pool = Seeds_Pool()
        # self.parameter_constraint = Parameter_Operator().load_parameter_constraint(config["parameter_constraints_json_path"])
        self.sequence_constraint_dict = {}

        self.packet_identifier_list = []
        self.client_id_list = []

        self.Fuzzing_Var = Fuzzing_Var()
        if start_broker:
            self.Fuzzing_Var.current_proc = start_mqtt_broker(config["mqtt_broker_start_cmd"])

        self.Socket_Var = {
            "Client_Id": None,
            "MQTT_Version": config["sut-info"]["version"]
        }
        self.Phase_State_Var = {
            "Qos": None,
            "Packet_Identifier": None,
            "Pkt_Parameter_Dict": { }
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

    def experiment_for_compliance_interaction(self):
        pass

    def testing_traverse_ipm(self):
        phase_list = self.generate_interaction_sequence()
        pkt_and_response_list = self.match_pkt_and_response(phase_list)
        pprint(pkt_and_response_list)

        self.Socket_Var["ClientId"] = self.generate_mqtt_id("ClientId")
        self.Phase_State_Var["Pkt_Parameter_Dict"] = {}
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

        # CVE-2019-11779 : SUBSCRIBE with invalid topic filter
        # if pkt_name == "SUBSCRIBE" and "Topic" in pkt_constraint:
        #     if len(pkt_constraint["Topic"]) >= 66550 and "/" in pkt_constraint["Topic"]:
        #         self.cve_num_set.add("CVE-2019-11779")
        #         return "CVE-2019-11779"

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
        # ===============
        if self.Fuzzing_Var.fuzz_iter_count % 100 == 0:
            with open(config["error_response_count"], "a") as file:
                file.write(f"{self.Fuzzing_Var.error_parse_counter}\n")
        # ===============
        self.terminal_fuzzing_flag = False
        self.Fuzzing_Var.current_pkt_bytearray = ""
        self.Fuzzing_Var.this_round_pkt_hex = ""
        self.Fuzzing_Var.fuzz_iter_count += 1
        self.Fuzzing_Var.current_pkt_template = []
        self.Phase_State_Var["Pkt_Parameter_Dict"] = {}

        phase_list = self.generate_interaction_sequence()
        pkt_and_response_list = self.match_pkt_and_response(phase_list)

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(0.1)

        try:
            s.connect((config["sut-info"]["host"], int(config["sut-info"]["port"])))
        except ConnectionRefusedError:
            print('socket connect fail...retrying')

        self.Socket_Var["ClientId"] = self.generate_mqtt_id("ClientId")
        for matched_dict in pkt_and_response_list:
            if self.terminal_fuzzing_flag:
                break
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

                if packet_name == "DISCONNECT":
                    # 如果一直到DISCONNECT数据包仍然没有连接中断，则进行序列变异，插入一些新的数据包
                    pkt = self.sequence_mutator()
                else:
                    pkt = ''

                # pkt += self.gain_packet(pkt_constraint, response_constraint)
                # pkt_bytearray = bytearray.fromhex(pkt)
                # pkt_bytearray = hex_encode(pkt)
                # pkt_bytearray = binascii.unhexlify(pkt + '0' if len(pkt) % 2!= 0 else '')
                try:
                    pkt += self.gain_packet(pkt_constraint, response_constraint)
                    pkt_bytearray = binascii.unhexlify(pkt)
                # except Exception as e:
                except FunctionTimedOut:
                    if pkt_constraint["Mode"] == "compliance":
                        pkt_constraint = {"PacketName": pkt_constraint["PacketInfo"]}
                    else:
                        pkt_constraint = {"PacketName": pkt_constraint["PacketInfo"]["PacketName"]}
                    pkt = self.gain_packet(pkt_constraint, None, generate_mode=True)
                    pkt_bytearray = binascii.unhexlify(pkt)

                    self.parameter_mutation_space.current_mutate_var = {
                        "status": False,
                        "packet": None,
                        "parameter": None,
                        "event": None
                    }
                except:
                    if self.parameter_mutation_space.current_mutate_var["status"]:
                        self.parameter_mutation_space.current_mutate_var["event"] = -1
                        # 处理由radasma变异导致的数据包无法解析
                        if pkt_constraint["Mode"] == "compliance":
                            pkt_constraint = {"PacketName": pkt_constraint["PacketInfo"]}
                        else:
                            pkt_constraint = {"PacketName": pkt_constraint["PacketInfo"]["PacketName"]}
                        pkt = self.gain_packet(pkt_constraint, None, generate_mode=True)
                        pkt_bytearray = binascii.unhexlify(pkt)
                    elif self.terminal_fuzzing_flag:
                        if pkt_constraint["Mode"] == "compliance":
                            pkt_constraint = {"PacketName": pkt_constraint["PacketInfo"]}
                        else:
                            pkt_constraint = {"PacketName": pkt_constraint["PacketInfo"]["PacketName"]}
                        pkt = self.gain_packet(pkt_constraint, None, generate_mode=True)
                        pkt_bytearray = binascii.unhexlify(pkt)
                    else:
                        pprint(self.current_seed_template)
                        exit(f"binascii.unhexlify(pkt) error: {pkt}")

                self.Fuzzing_Var.current_pkt_bytearray = pkt_bytearray
                self.Fuzzing_Var.current_pkt_hex = pkt
                self.Fuzzing_Var.this_round_pkt_hex += pkt
                # print(f"{packet_name}: {pkt}")
                # print(f"{packet_name}: {pkt_bytearray}")
                response_code = self.send_and_recv(s, sleep_time=config["time_settings"]["sleep_time"], delay_time=config["time_settings"]["timeout_limit"])
                if self.parameter_mutation_space.current_mutate_var["status"] is True:
                    parse_code = self.parameter_mutation_space.parse_response(response_code, self.Fuzzing_Var.current_response_pkt)
                    if parse_code == 1:
                        self.Fuzzing_Var.error_parse_counter += 1
                crash_state = self.handel_crash(response_code)

                # # ====== begin confirm bug ======
                # confirm_result = self.confirm_bug(packet_name, self.current_seed_template)
                # if confirm_result is not None:
                #     if confirm_result == "CVE-2021-41039":
                #         pkt_constraint["Property"] = len(pkt_constraint["Property"])
                #     with open("./cve_re.log", "a") as c:
                #         c.write(f"cve_num: {confirm_result} \ntrigger_seconds: {self.Fuzzing_Var.get_fuzzing_during_time()}\nseed: {self.current_seed_template} \n")
                #         c.close()
                # if len(self.cve_num_set) == 4:
                #     self.safe_exit()
                #     exit("cve down!")
                # # ====== end confirm bug ======

                # 没有发生crash，解析数据包
                if crash_state == 0 and response_code == 0 and response_constraint is not None:
                    self.decoder = MQTT_Decoder(packet_name, self.Fuzzing_Var.current_pkt_hex, str(self.Fuzzing_Var.current_response_pkt), protocol_version=self.Socket_Var["MQTT_Version"], phase_var=self.Phase_State_Var)
                    # try:
                    # self.decoder.compare_packet_with_constraint(response_constraint)
                    pkt_type = self.decoder.parse_pkt_to_pkt_type()
                    if pkt_type == "DISCONNECT":
                        self.terminal_fuzzing_flag = True
                    # except FunctionTimedOut:
                    #     self.decoder.compare_fail_flag = True

                    # if self.decoder.compare_error_flag:
                    #     self.decoder.save_error_response_pair_to_local()

                    self.decoder = MQTT_Decoder(packet_name, self.Fuzzing_Var.current_pkt_hex,
                                                str(self.Fuzzing_Var.current_response_pkt),
                                                protocol_version=self.Socket_Var["MQTT_Version"],
                                                phase_var=self.Phase_State_Var)
                    self.decoder.compare_packet_with_constraint(response_constraint)
                    if self.decoder.compare_error_flag:
                        self.seed_pool.add_testcase_to_pool(packet_name, pkt_constraint, response_constraint)
                        self.unexpected_testcase += 1
                # # self.multi_arm_bandit(response_parser_result)
                if response_code == -1:
                    self.terminal_fuzzing_flag = True
        s.close()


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
        return phase_obj_list

    def multi_arm_bandit(self, response_parser_result):
        pass

    def select_seed(self, packet_name, constraint=None):
        """
        根据数据包名称选择种子
        根据Qos选择种子
        更新Phase内的Packet_Identifier
        """
        qos = self.Phase_State_Var["Qos"]

        tmp_seed_list = []
        if packet_name not in ["CONNECT", "DISCONNECT", "PUBREL"]:
            for seed_template in self.seed_pool.pool[packet_name]:
                # 找到列表中qos相符的种子
                if seed_template["Qos"] == qos:
                    tmp_seed_list.append(seed_template)
        else:
            tmp_seed_list = self.seed_pool.pool[packet_name]

        with open(config["mqtt_template_file"], "r") as f:
            template = json.load(f)[packet_name]

        if len(tmp_seed_list) == 0:
            # Some packet types (notably AUTH in the current seed file) have a
            # coder/template but no seed corpus entry.  Use the template as a
            # compliant base instead of terminating offline traversal/fuzzing.
            selected_seed = {}
            selected_test_case = template
            if "Packet_Identifier" in selected_test_case:
                selected_test_case["Packet_Identifier"] = self.Phase_State_Var["Packet_Identifier"]
            if "Qos" in selected_test_case:
                selected_test_case["Qos"] = self.Phase_State_Var["Qos"]
            if "ClientId" in selected_test_case:
                selected_test_case["ClientId"] = self.Socket_Var["ClientId"]
            return selected_test_case

        if constraint is None:
            selected_seed = random.choice(tmp_seed_list)
        else:
            # 根据约束条件选择种子
            selected_seed = get_seed_from_constraint(tmp_seed_list, constraint)

        # debug info
        if selected_seed is None:
            exit(f"select_seed in select_seed error: \n Qos: {qos} \n packet_name: {packet_name} \n constraint: {constraint} \n")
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

    def sequence_mutator(self):
        sequence_mutation_rate = config["mutation-settings"]["sequence_mutation_rate"]
        # mutator = Sequence_Operator(self.Phase_State_Var)

        if random.random() < sequence_mutation_rate:
            inserted_packets_list = ["CONNECT", "PUBREC", "PUBREL", "PUBCOMP", "SUBACK", "UNSUBACK", "PINGRESP",
                                     "CONNACK", "PUBLISH", "SUBSCRIBE", "UNSUBSCRIBE", "AUTH"]
            packet_name = random.choice(inserted_packets_list)

            return self.gain_packet({"PacketName": packet_name}, generate_mode=True)
        else:
            return ''
            # self.terminal_fuzzing_flag = True
        # if mutator.mutate_data_to_template(constraint, parameter_dict) == -1:
        #     self.Fuzzing_Var.radamsa_fuzz_flag = True
        # else:
        #     mutator.replace_compliance_data_to_templeate(constraint, parameter_dict)

    def parameter_mutator(self, parameter_dict, packet_name):
        parameter_mutation_rate = config["mutation-settings"]["parameter_mutation_rate"]
        parameter_constraint_mutation_rate = config["mutation-settings"]["parameter_constraint_mutation_rate"]
        single_radamsa_mutator_rate = config["mutation-settings"]["parameter_mutator_select_rate"]["single_radamsa_mutator"]
        multiple_radamsa_mutator = config["mutation-settings"]["parameter_mutator_select_rate"]["multiple_radamsa_mutator"]
        add_fields_rate = config["mutation-settings"]["parameter_mutator_select_rate"]["add_fields"]
        # 根据概率决定是否进行参数变异
        if random.random() < parameter_mutation_rate:
            mutator = Parameter_Operator(config)
            if random.random() < parameter_constraint_mutation_rate:
                self.terminal_fuzzing_flag = True
                mutator.mutate_from_constraint(packet_name, parameter_dict)
            else:
                X = random.random()
                try:
                    if 0 < X < add_fields_rate:
                        add_dict = mutator.mutate_by_add_fields(parameter_dict)
                        # 合并参数字段，可能出现字段重复的情况
                        # parameter_dict.update(add_dict)
                    elif add_fields_rate < random.random() < single_radamsa_mutator_rate:
                        radamsa_parameter = self.parameter_mutation_space.select_random_parameter(packet_name)
                        mutator.mutate_parameter_by_radamsa(parameter_dict, radamsa_parameter)

                        self.parameter_mutation_space.current_mutate_var["status"] = True
                        self.parameter_mutation_space.current_mutate_var["packet"] = packet_name
                        self.parameter_mutation_space.current_mutate_var["parameter"] = radamsa_parameter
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
                    # 这个是输出错误的具体原因
                    print(e)  # 输出：division by zero
                    print(self.parameter_mutation_space.current_mutate_var)
                    # print(radamsa_parameter)
                    print(parameter_dict)
                    print(
                        sys.exc_info())  # 输出：(<class 'ZeroDivisionError'>, ZeroDivisionError('division by zero'), <traceback object at 0x000001A1A7B03380>)
                    # 以下两步都是输出错误的具体位置，报错行号位置在第几行
                    print('\n', '>>>' * 20)
                    print(traceback.print_exc())
                    print('\n', '>>>' * 20)
                    print(traceback.format_exc())
                    exit()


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

    def sequence_parameter_replace(self, parameter_dict, constraint):
        """
        根据约束条件替换参数
        """
        replacer = Sequence_Operator(self.Phase_State_Var)
        replacer.replace_compliance_data_to_templeate(constraint, parameter_dict)
        # TODO: Debug!!!
        # try:
        #     replacer.replace_compliance_data_to_templeate(constraint, parameter_dict)
        # except Exception as e:
        #     print(e)
        #     print("line 535")
        #     exit()

    @func_set_timeout(10)
    def gain_packet(self, constraint=None, response_constraint=None, generate_mode=False):
        # if self.sequence_mutate_flag:
        # 根据参数进行修改或变异
        if generate_mode is False:
            if constraint["Mode"] == "compliance":
                packet_name = constraint["PacketInfo"]
                if packet_name in ["C_AUTH", "S_AUTH"]:
                    packet_name = "AUTH"
                parameter_dict = self.select_seed(packet_name)
                self.parameter_mutator(parameter_dict, packet_name)
            else:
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
                    if packet_name in ["C_AUTH", "S_AUTH"]:
                        packet_name = "AUTH"
                    parameter_dict = self.select_seed(packet_name, constraint)
                    self.sequence_parameter_replace(parameter_dict, constraint)
                    # self.sequence_mutator(parameter_dict, constraint)
                else:
                    packet_name = constraint["PacketInfo"]["PacketName"]
                    if packet_name in ["C_AUTH", "S_AUTH"]:
                        packet_name = "AUTH"
                    parameter_dict = self.select_seed(packet_name)
                    # 根据约束条件进行变异
                    # self.sequence_mutator(parameter_dict, constraint)
                    self.sequence_parameter_replace(parameter_dict, constraint)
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
                pkt = auth.Auth(protocol_version=self.Socket_Var["MQTT_Version"]).toString()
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
                        if index + 1 < len(constraints) and constraints[index + 1].get("Object") == "SERVER":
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

    def send_and_recv(self, sock, sleep_time=0.02, delay_time=2):
        time.sleep(sleep_time)
        try:
            sock.send(self.Fuzzing_Var.current_pkt_bytearray)
        except ConnectionRefusedError:
            print('\033[31mCRASH!!!FOLLOWING PACKETS CAUSED CRASH!!!\033[0m')
            print(self.Fuzzing_Var.current_pkt_bytearray)
            if config["fuzzing_setting"]["enable_save_response_to_csv"]:
                compliance_response_to_csv(self.Fuzzing_Var.fuzz_iter_count, self.Fuzzing_Var.current_pkt_bytearray, "ConnectionRefusedError", config["compliance_response_path"])
            # save_as_pcap(state_var.log_for_pkt, './data/log_pkt/connectionrefused/')
            # self.Fuzzing_Var.crash_count += 1
            sock.close()
            return 1
        except ConnectionResetError:
            print('\033[31mConnection closed after sending the payload\033[0m')
            if config["fuzzing_setting"]["enable_save_response_to_csv"]:
                compliance_response_to_csv(self.Fuzzing_Var.fuzz_iter_count, self.Fuzzing_Var.current_pkt_bytearray, "ConnectionResetError", config["compliance_response_path"])
            # save_as_pcap(state_var.log_for_pkt, './data/log_pkt/connectionreset/')
            self.Fuzzing_Var.counter["connectionreset"] += 1
            self.Fuzzing_Var.total_protocol_error += 1
            sock.close()
            return -1
        except BrokenPipeError:
            print('\033[31mBrokenPipeError: [Errno 32] Broken pipe\033[0m')
            if config["fuzzing_setting"]["enable_save_response_to_csv"]:
                compliance_response_to_csv(self.Fuzzing_Var.fuzz_iter_count, self.Fuzzing_Var.current_pkt_bytearray, "BrokenPipeError", config["compliance_response_path"])
            # save_as_pcap(state_var.log_for_pkt, './data/log_pkt/brokenpipe/')
            self.Fuzzing_Var.counter["brokenpipe"] += 1
            self.Fuzzing_Var.total_protocol_error += 1
            sock.close()
            return -1
        except OSError:
            print('\033[31mOSError: [Errno 22] Invalid argument\033[0m')
            if config["fuzzing_setting"]["enable_save_response_to_csv"]:
                compliance_response_to_csv(self.Fuzzing_Var.fuzz_iter_count, self.Fuzzing_Var.current_pkt_bytearray, "OSError", config["compliance_response_path"])
            print('\033[31mError packets:\033[0m', self.Fuzzing_Var.current_pkt_bytearray)
            self.Fuzzing_Var.total_protocol_error += 1
            sock.close()
            # self.Fuzzing_Var.total_protocol_error += 1
            return -1
        # except ValueError:
        #     print('\033[31mValueError: non-hexadecimal number found in fromhex() arg\033[0m')
        #     print('\033[31mError packets:\033[0m', raw)
        #     sock.close()

        # ready = select.select([sock], [], [], delay_time)

        poller = select.poll()
        poller.register(sock, select.POLLIN)
        events = poller.poll(delay_time * 1000)  # 将延迟时间转换为毫秒

        # if ready[0]:
        if events:
            state_var.dos_count = 0
            try:
                recv = sock.recv(1024)
                print('\033[32mresponse: %s\033[0m' % binascii.hexlify(recv))
                # self.Fuzzing_Var.current_response_pkt = str(binascii.hexlify(recv))
                self.Fuzzing_Var.current_response_pkt = binascii.hexlify(recv)
                if config["fuzzing_setting"]["enable_save_response_to_csv"]:
                    compliance_response_to_csv(self.Fuzzing_Var.fuzz_iter_count, self.Fuzzing_Var.current_pkt_bytearray,
                                               self.Fuzzing_Var.current_response_pkt, config["compliance_response_path"])
                self.Fuzzing_Var.dos_count = 0
                self.Fuzzing_Var.dos_tmp_pkt = ''
                return 0
            except socket.timeout:
                print('\033[31mtime out!\033[0m')  # 会发生吗？
                if config["fuzzing_setting"]["enable_save_response_to_csv"]:
                    compliance_response_to_csv(self.Fuzzing_Var.fuzz_iter_count, self.Fuzzing_Var.current_pkt_bytearray,
                                               "time out!", config["compliance_response_path"])
                self.Fuzzing_Var.counter["timeout"] += 1
                self.Fuzzing_Var.total_protocol_error += 1
                sock.close()
                return -1
            except ConnectionResetError:
                print('\033[31mConnection closed after sending the payload\033[0m')
                if config["fuzzing_setting"]["enable_save_response_to_csv"]:
                    compliance_response_to_csv(self.Fuzzing_Var.fuzz_iter_count, self.Fuzzing_Var.current_pkt_bytearray,
                                               "ConnectionResetError", config["compliance_response_path"])
                self.Fuzzing_Var.counter["connectionreset"] += 1
                self.Fuzzing_Var.total_protocol_error += 1
                sock.close()
                return -1
        else:
            print('\033[31mError:\t\t\tBroker was not ready for reading.Shutdown this sock\033[0m')
            # save_as_pcap(state_var.log_for_pkt, './data/log_pkt/timeout/')
            self.Fuzzing_Var.counter["timeout"] += 1
            self.Fuzzing_Var.dos_count += 1
            self.Fuzzing_Var.dos_tmp_pkt += self.Fuzzing_Var.current_pkt_hex
            if config["fuzzing_setting"]["enable_save_response_to_csv"]:
                compliance_response_to_csv(self.Fuzzing_Var.fuzz_iter_count, self.Fuzzing_Var.current_pkt_bytearray,
                                           "timeout", config["compliance_response_path"])
            self.Fuzzing_Var.total_protocol_error += 1
            sock.close()
            return -1

    def handel_crash(self, response_code):
        proc_status = self.Fuzzing_Var.current_proc.poll()
        # proc_status = None
        # print(proc_status)
        if proc_status is None:
            pass
        elif proc_status <= 0 or response_code == 1:
            print('\033[31mCRASH!!!FOLLOWING PACKETS CAUSED CRASH!!!\033[0m')
            print(self.Fuzzing_Var.current_pkt_bytearray)

            fuzz_during_time = self.Fuzzing_Var.get_fuzzing_during_time()
            print('\033[31mlogging crash packet\033[0m')
            log_crash = open(config["crash_log_file"], 'a')
            # now_time = datetime.datetime.now()
            # log_crash.write('%s\n' % (now_time - state_var.start_fuzz_time).strftime('%Y-%m-%d %H:%M:%S'))
            log_crash.write('%s\n' % fuzz_during_time)
            log_crash.write('%s\n' % self.Fuzzing_Var.current_pkt_bytearray)
            log_crash.write('%s\n' % self.Fuzzing_Var.this_round_pkt_hex)

            save_as_pcap(self.Fuzzing_Var.current_pkt_bytearray, config["crash_pcap_path"], fuzz_during_time)
            log_crash.close()

            self.Fuzzing_Var.crash_count += 1
            self.Fuzzing_Var.dos_count = 0
            self.Fuzzing_Var.dos_tmp_pkt = ''
            self.Fuzzing_Var.current_proc.kill()
            self.Fuzzing_Var.current_proc = start_mqtt_broker(config['mqtt_broker_start_cmd'])

            return 1

        if self.Fuzzing_Var.dos_count > 4:
            print("\033[31mDOS!!!FOLLOWING PACKETS CAUSED DOS!!!\033[0m")
            print(self.Fuzzing_Var.dos_tmp_pkt)
            print('\033[31mlogging dos packet\033[0m')
            # self.Fuzzing_Var.dos_count += 1
            log_crash = open(config['dos_log_file'], 'a')
            # now_time = datetime.datetime.now()
            # log_crash.write('%s\n' % (now_time - state_var.start_fuzz_time).strftime('%Y-%m-%d %H:%M:%S'))
            log_crash.write('%s\n' % self.Fuzzing_Var.get_fuzzing_during_time())
            log_crash.write('%s\n' % self.Fuzzing_Var.dos_tmp_pkt)
            log_crash.close()

            self.Fuzzing_Var.dos_count = 0
            self.Fuzzing_Var.dos_tmp_pkt = ''
            self.Fuzzing_Var.current_proc.kill()
            self.Fuzzing_Var.current_proc = start_mqtt_broker(config['mqtt_broker_start_cmd'])
            print('=' * 20)
            print(self.Fuzzing_Var.current_proc.poll())
            return 1

        if self.Fuzzing_Var.total_protocol_error == config["protect_for_overload"]:
            self.Fuzzing_Var.total_protocol_error = 0
            self.Fuzzing_Var.current_proc.kill()
            # 增加额外的休眠时间
            time.sleep(config["time_settings"]["broker_start_delay"])
            self.Fuzzing_Var.current_proc = start_mqtt_broker(config['mqtt_broker_start_cmd'])
        return 0

    # @atexit.register
    def safe_exit(self):
        self.Fuzzing_Var.print_fuzzing_state_var_with_simple_ui()
        self.parameter_mutation_space.display_mutation_energy()
        if self.Fuzzing_Var.current_proc is not None:
            self.Fuzzing_Var.current_proc.kill()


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
