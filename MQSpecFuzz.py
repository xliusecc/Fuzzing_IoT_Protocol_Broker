from libs.IPM_Packet import MQTT_Interprocedual
from mqtt_coder import connect, connack, publish, puback, pubrec, pubrel, pubcomp, subscribe, suback, unsubscribe, unsuback, pingreq, pingresp, disconnect
from libs.Seed_Selection import Seeds_Pool
from libs.utils import *

import json
from pprint import pprint


class MQSpecFuzzer:
    def __init__(self):
        self.ipm_obj = MQTT_Interprocedual()
        self.ipm_obj.build_interprocedual_model("./sequence_constraint.json")
        # self.seed_pool = Seeds_Pool()
        self.seed_pool = Seeds_Pool()

        self.packet_identifier_list = []

        self.Phase_State_Var = {
            "Qos": None,
            "Packet_Identifier": None
        }

    def start_fuzzing(self):
        phase_list = self.generate_interaction_sequence()
        pkt_and_response_list = match_pkt_and_response(phase_list)

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.1)

        try:
            s.connect((config["sut-info"]["host"], config["sut-info"]["port"]))
        except ConnectionRefusedError:
            print('socket connect fail...retrying')

        for pair_list in pkt_and_response_list:
            self.set_phase_state_var(pair_list)
            for pair in pair_list:
                (pkt_constraint, response_constraint) = pair.items()[0]
                pkt = self.gain_packet(pkt_constraint)
                pkt_bytearray = bytearray.fromhex(pkt)
                response_pkt = send_and_ret_response(s, pkt_bytearray)
                response_parser_result = self.parse_ack_packet(response_constraint, response_pkt)
                self.multi_arm_bandit(response_parser_result)

    def set_phase_state_var(self, pair_list):
        # 提取pair_list中最大的Qos
        tmp_qos_list = []
        for pair in pair_list:
            (pkt_constraint, response_constraint) = pair.items()[0]
            if pkt_constraint["Qos"] is not None and pkt_constraint["Qos"] is not "Any":
                tmp_qos_list.append(pkt_constraint["Qos"])
        qos_list = [x for x in tmp_qos_list if isinstance(x, int)]
        self.Phase_State_Var["Qos"] = max(qos_list)
        self.Phase_State_Var["Packet_Identifier"] = self.generate_mqtt_client_id()

    def generate_interaction_sequence(self):
        trigger_obj_list = self.ipm_obj.generate_mqtt_sequence()
        for phase_list in trigger_obj_list:
            print("================")
            for trigger_obj in phase_list:
                constraint = trigger_obj.get_trigger_constraint()
                pprint(constraint)
        return trigger_obj_list

    # def generate_snd_packet(self, packet_name, constraint):
    #     """
    #     Constraint Format:
    #     {'Mode': 'compliance',
    #      'Object': 'CLIENT',
    #      'PacketInfo': 'UNSUBSCRIBE',
    #      'Qos': 2}
    #      {'Mode': 'mutated',
    #      'Object': 'SERVER',
    #      'PacketInfo': {'Constrain': ['=', ['PUBREL', 'Packet_Identifier']],
    #                     'PacketName': 'PUBCOMP',
    #                     'ParameterName': 'Packet_Identifier',
    #                     'Property': 'Relation'},
    #      'Qos': 2}
    #     """
    #     if constraint["Mode"] == "comliance":
    #         packet_name = Packet_Generator.gain_packet(constraint["PacketInfo"], {})

    # def parse_ack_packet(self, constraint, response_hex_str):
    #     """
    #     parse_result = decode_mqtt_packet(hex_str)
    #     """
    #     parse_result = decode_mqtt_packet(response_hex_str)
    #     return parse_result

    def multi_arm_bandit(self, response_parser_result):
        pass

    # def fuzz_schedule(self):
    #     for pair in self.pkt_and_response_list:
    #         (pkt_constraint, response_constraint) = pair.items()[0]
    #         pkt = Packet_Generator.gain_packet(pkt_constraint)
    #         pkt_bytearray = bytearray.fromhex(pkt)
    #         response_pkt = send_and_ret_response(s, pkt_bytearray)
    #         response_parser_result = self.parse_ack_packet(response_constraint, response_pkt)
    #         self.multi_arm_bandit(response_parser_result)

    def select_seed(self, packet_name):
        qos = self.Phase_State_Var["Qos"]

        tmp_seed_list = []
        for seed_template in self.seed_pool.pool[packet_name]:
            # 找到列表中qos相符的种子
            if seed_template["Qos"] == qos:
                tmp_seed_list.append(seed_template)
        selected_seed = random.choice(tmp_seed_list)

        with open(config["mqtt_template_path"] + packet_name + ".json", "r") as f:
            template = json.load(f)[packet_name]

        selected_test_case = template.update(selected_seed)
        return selected_test_case

    def mutator(self, parameter_dict, constraint=None):
        if parameter_dict is None:
            # 调用Radamsa或state信息进行变异
            return parameter_dict
        else:
            # 根据Constraint进行变异
            return parameter_dict

    def generate_mqtt_client_id(self):
        """
        生成不重复的 MQTT ClientID

        Returns:
            str: 不重复的 ClientID
        """
        # 定义生成 ClientID 的长度
        id_length = 12

        while True:
            # 生成随机的 ClientID
            client_id = ''.join(random.choices(string.ascii_letters + string.digits, k=id_length))

            # 检查是否重复
            if client_id not in self.packet_identifier_list:
                self.packet_identifier_list.append(client_id)
                return client_id

    def gain_packet(self, constraint):
        # 根据参数进行修改或变异
        if constraint["Mode"] is "compliance":
            packet_name = constraint["PacketInfo"]
            parameter_dict = self.select_seed(packet_name)
            # mutated_parameter_dict = self.mutator(parameter_dict)
        else:
            packet_name = constraint["PacketInfo"]["PacketName"]
            parameter_dict = self.select_seed(packet_name)
            # 根据约束条件进行变异
            parameter_dict = self.mutator(parameter_dict, constraint)

        # 生成数据包
        if packet_name == "CONNECT":
            return connect.Connect("state_fuzz", parameter_dict).toString()
        elif packet_name == "PUBLISH":
            return publish.Publish("state_fuzz", parameter_dict).toString()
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
    Fuzzer.generate_interaction_sequence()