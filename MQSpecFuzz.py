from libs.IPM_Packet import MQTT_Interprocedual
from libs.Mutation_Operator import Parameter_Operator, Mutation_Operator, Response_Parser, Sequence_Operator
from mqtt_coder import connect, connack, publish, puback, pubrec, pubrel, pubcomp, subscribe, suback, unsubscribe, unsuback, pingreq, pingresp, disconnect
from libs.Seed_Selection import Seeds_Pool
from libs.utils import *

import json
from pprint import pprint


class MQSpecFuzzer:
    def __init__(self):
        self.ipm_obj = MQTT_Interprocedual()
        self.ipm_obj.build_interprocedual_model("./sequence_constraint.json")
        # self.ipm_obj.generate_phase_image()
        self.seed_pool = Seeds_Pool()
        self.parameter_constraint = Parameter_Operator().load_parameter_constraint(config["parameter_constraints_json_path"])
        self.sequence_constraint_dict = {}

        self.packet_identifier_list = []
        self.client_id_list = []

        self.Socket_Var = {
            "Client_ID": None
        }
        self.Phase_State_Var = {
            "Qos": None,
            "Packet_Identifier": None,
            "Pkt_Parameter_List": []
        }

        self.sequence_mutate_flag = False
        self.terminal_fuzzing_flag = False

    def load_sequence_constraint(self, sequence_constraint_path):
        with open(sequence_constraint_path, "r") as f:
            self.sequence_constraint_dict = json.load(f)



    def testing_traverse_ipm(self):
        phase_list = self.generate_interaction_sequence()
        # pkt_and_response_list = match_pkt_and_response(phase_list)
        print("********************************")
        # qos, phase = phase_list
        for phase in phase_list:
            print("---------------------")
            # print("Phase: ", i)
            for trigger_obj in phase:
                print(f"trigger num: {trigger_obj.trigger_num}")
                print(f"trigger token: {trigger_obj.constraint_token}")
                constraint = trigger_obj.get_trigger_constraint()
                pprint(constraint)
                print("\n")
        # pprint(phase_list)

    def start_fuzzing(self):
        phase_list = self.generate_interaction_sequence()
        pkt_and_response_list = self.match_pkt_and_response(phase_list)

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.1)

        try:
            s.connect((config["sut-info"]["host"], config["sut-info"]["port"]))
        except ConnectionRefusedError:
            print('socket connect fail...retrying')

        self.Socket_Var["ClientID"] = self.generate_mqtt_id("ClientID")
        for matched_dict in pkt_and_response_list:
            QoS, pair_list = matched_dict.items()

            self.set_phase_state_var(QoS)
            for pair in pair_list:
                if self.terminal_fuzzing_flag:
                    break
                (pkt_constraint, response_constraint) = pair.items()
                pkt = self.gain_packet(pkt_constraint, response_constraint)
                pkt_bytearray = bytearray.fromhex(pkt)
                response_pkt = send_and_ret_response(s, pkt_bytearray)
                # response_parser_result = self.parse_ack_packet(response_constraint, response_pkt)
                # self.multi_arm_bandit(response_parser_result)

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
        self.Phase_State_Var["Pkt_Parameter_List"] = []

    def generate_interaction_sequence(self):
        trigger_obj_list = self.ipm_obj.generate_mqtt_sequence()
        for phase_list in trigger_obj_list:
            print("================")
            for trigger_obj in phase_list:
                constraint = trigger_obj.get_trigger_constraint()
                pprint(constraint)
        return trigger_obj_list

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
        if packet_name not in ["CONNECT", "DISCONNECT"]:
            for seed_template in self.seed_pool.pool[packet_name]:
                # 找到列表中qos相符的种子
                if seed_template["Qos"] == qos:
                    tmp_seed_list.append(seed_template)
        else:
            tmp_seed_list = self.seed_pool.pool[packet_name]

        if constraint is None:
            selected_seed = random.choice(tmp_seed_list)
        else:
            # 根据约束条件选择种子
            selected_seed = get_seed_from_constraint(tmp_seed_list, constraint)

        with open(config["mqtt_template_path"] + packet_name + ".json", "r") as f:
            template = json.load(f)[packet_name]

        selected_test_case = template.update(selected_seed)

        if "Packet_Identifier" in selected_seed:
            selected_seed["Packet_Identifier"] = self.Phase_State_Var["Packet_Identifier"]
        if "Qos" in selected_seed:
            selected_seed["Qos"] = self.Phase_State_Var["Qos"]
        if "ClientID" in selected_seed:
            selected_seed["ClientID"] = self.Socket_Var["ClientID"]

        # if "ClientID" in selected_seed:
        #     self.Phase_State_Var["ClientID"] = selected_seed["ClientID"]

        return selected_test_case

    def sequence_mutator(self, parameter_dict, constraint):
        self.terminal_fuzzing_flag = True
        mutator = Sequence_Operator(self.Phase_State_Var)
        mutator.mutate_value_constraint(constraint, parameter_dict)


    def parameter_mutator(self, parameter_dict, packet_name):
        parameter_mutation_rate = config["mutation-settings"]["parameter_mutation_rate"]
        # 根据概率决定是否进行参数变异
        if random.random() < parameter_mutation_rate:
            self.terminal_fuzzing_flag = True
            mutator = Parameter_Operator(config)
            mutator.mutate_from_constraint(packet_name, parameter_dict)


    def generate_mqtt_id(self, id_name):
        """
        生成不重复的 MQTT ClientID和Packet_Identifier

        Returns:
            str: 不重复的 ID
        """
        # 定义生成 ClientID 的长度
        id_length = 12

        while True:
            # 生成随机的 ClientID
            client_id = ''.join(random.choices(string.ascii_letters + string.digits, k=id_length))

            # 检查是否重复
            if id_name == "Packet_Identifier":
                if client_id not in self.packet_identifier_list:
                    self.packet_identifier_list.append(client_id)
                    return client_id
            elif id_name == "ClientID":
                if client_id not in self.client_id_list:
                    self.client_id_list.append(client_id)
                    return client_id

    def sequence_parameter_replace(self, parameter_dict, constraint):
        """
        根据约束条件替换参数
        """
        replacer = Sequence_Operator(self.Phase_State_Var)
        replacer.replace_compliance_data_to_templeate(constraint, parameter_dict)

    def gain_packet(self, constraint, response_constraint):
        if self.sequence_mutate_flag:
            # 根据参数进行修改或变异
            if constraint["Mode"] == "compliance":
                packet_name = constraint["PacketInfo"]
                parameter_dict = self.select_seed(packet_name)

            else:
                if response_constraint["PacketInfo"]["Action"] == "CCASP":
                    packet_name = constraint["PacketInfo"]["PacketName"]
                    parameter_dict = self.select_seed(packet_name)
                    self.sequence_parameter_replace(parameter_dict, constraint)
                else:
                    packet_name = constraint["PacketInfo"]["PacketName"]
                    parameter_dict = self.select_seed(packet_name)
                    # 根据约束条件进行变异
                    self.sequence_mutator(parameter_dict, constraint)
        else:
            packet_name = constraint["PacketInfo"]
            parameter_dict = self.select_seed(packet_name)
            # 进行参数约束变异或Radamsa变异
            self.parameter_mutator(parameter_dict, packet_name)

            if packet_name == "DISCONNECT" and self.terminal_fuzzing_flag is False:
                # TODO: 生成一些插入的数据包
                pass

        # 生成数据包
        if packet_name == "CONNECT":
            return connect.Connect("state_fuzz", parameter_dict).toString()
        elif packet_name == "PUBLISH":
            return publish.Publish("state_fuzz", parameter_dict).toString()
        elif packet_name == "PUBREL":
            return pubrel.Pubrel("state_fuzz", parameter_dict).toString()
        elif packet_name == "SUBSCRIBE":
            return subscribe.Subscribe("state_fuzz", parameter_dict).toString()
        elif packet_name == "UNSUBSCRIBE":
            return unsubscribe.Unsubscribe("state_fuzz", parameter_dict).toString()
        elif packet_name == "PINGREQ":
            return pingreq.Pingreq().toString()
        elif packet_name == "DISCONNECT":
            return disconnect.Disconnect().toString()
        else:
            raise ValueError("Invalid Packet Name")

    def match_pkt_and_response(self, phase_list):
        """
        将Phase内的数据包和响应数据包进行匹配,并且判断是否包含sequence的变异
        ret:[{QoS: [{pkt1: response1}, {pkt2: response2}, ...]}]
        """
        matched_list = []
        phase_index = 0

        for pkt_dict in phase_list:
            QoS, pkt_list = pkt_dict.items()
            matched_list.append({QoS: []})
            # pkt_list中可能存在Client发送的数据包和Server响应的数据包,将其分别匹配起来，可能会存在Client发送没有对应响应的情况
            pkt_constraint_index = 0
            while pkt_constraint_index < len(pkt_list) - 1:
                # 判断mode是否为mutated
                if pkt_list[pkt_constraint_index].constraints["Mode"] == "mutated" or pkt_list[pkt_constraint_index + 1].constraints["Mode"] == "mutated":
                    self.sequence_mutate_flag = True
                if pkt_list[pkt_constraint_index].constraints["Object"] == "Client" and \
                        pkt_list[pkt_constraint_index + 1].constraints["Object"] == "Server":
                    matched_list[phase_index][QoS].append({
                        pkt_list[pkt_constraint_index].constraints: pkt_list[pkt_constraint_index + 1].constraints
                    })
                    pkt_constraint_index += 2
                elif pkt_list[pkt_constraint_index].constraints["Object"] == "Client" and \
                        pkt_list[pkt_constraint_index + 1].constraints["Object"] == "Client":
                    matched_list[phase_index][QoS].append({
                        pkt_list[pkt_constraint_index].constraints: None
                    })
                    pkt_constraint_index += 1
            phase_index += 1

        return matched_list


# class Packet_Generator:
#     def __init__(self, pkt_and_response_list):
#         self.seed_pool = Seeds_Pool()
#
#         self.Phase_State_Var = {
#             "Qos": None,
#             "Packet_Identifier": None
#         }
#
#     def fuzz_schedule(self):
#         for pair in self.pkt_and_response_list:
#             (pkt_constraint, response_constraint) = pair.items()[0]
#             pkt = Packet_Generator.gain_packet(pkt_constraint)
#             pkt_bytearray = bytearray.fromhex(pkt)
#             response_pkt = send_and_ret_response(s, pkt_bytearray)
#             response_parser_result = self.parse_ack_packet(response_constraint, response_pkt)
#             self.multi_arm_bandit(response_parser_result)
#
#     def select_seed(self, packet_name):
#         return {}
#
#     def mutator(self, parameter_dict, constraint):
#         return parameter_dict
#
#     def gain_packet(self, constraint):
#         # 根据参数进行修改或变异
#         if constraint["Mode"] is "compliance":
#             packet_name = constraint["PacketInfo"]
#             parameter_dict = self.select_seed(packet_name)
#         else:
#             packet_name = constraint["PacketInfo"]["PacketName"]
#             parameter_dict = self.select_seed(packet_name)
#             # 根据约束条件进行变异
#             parameter_dict = self.mutator(parameter_dict, constraint)
#
#         # 生成数据包
#         if packet_name == "CONNECT":
#             return connect.Connect("state_fuzz", parameter_dict).toString()
#         elif packet_name == "PUBLISH":
#             return publish.Publish("state_fuzz", parameter_dict).toString()
#         elif packet_name == "SUBSCRIBE":
#             return subscribe.Subscribe("state_fuzz", parameter_dict).toString()
#         elif packet_name == "UNSUBSCRIBE":
#             return unsubscribe.Unsubscribe("state_fuzz", parameter_dict).toString()
#         elif packet_name == "PINGREQ":
#             return pingreq.Pingreq().toString()
#         elif packet_name == "DISCONNECT":
#             return disconnect.Disconnect().toString()
#         else:
#             raise ValueError("Invalid Packet Name")


if __name__ == "__main__":
    # IPM = MQTT_Interprocedual()
    # IPM.build_interprocedual_model("./sequence_constraint.json")
    # construct_packet(IPM)

    # result = parse_ack_packet("323000102f646576696365732f6d652f7374616511a67b226d7367223a2022746869732069732061207061796c6f6164227d")
    # pprint(result)
    Fuzzer = MQSpecFuzzer()
    # Fuzzer.generate_interaction_sequence()
    Fuzzer.testing_traverse_ipm()