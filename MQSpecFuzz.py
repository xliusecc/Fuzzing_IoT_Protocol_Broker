from libs.IPM_Packet import MQTT_Interprocedual
from mqtt_coder import connect, connack, publish, puback, pubrec, pubrel, pubcomp, subscribe, suback, unsubscribe, unsuback, pingreq, pingresp, disconnect
from mqtt_decoder.mqtt_decoder import decode_mqtt_packet
from libs.Seed_Selection import Seeds_Pool
from libs.utils import *

import json
from pprint import pprint

class MQSpecFuzzer:
    def __init__(self):
        self.ipm_obj = MQTT_Interprocedual()
        self.ipm_obj.build_interprocedual_model("./sequence_constraint.json")
        # self.seed_pool = Seeds_Pool()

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

    def parse_ack_packet(self, constraint, response_hex_str):
        """
        parse_result = decode_mqtt_packet(hex_str)
        """
        parse_result = decode_mqtt_packet(response_hex_str)
        return parse_result

    def start_fuzzing(self):
        phase_list = self.generate_interaction_sequence()
        pkt_and_response_list = match_pkt_and_response(phase_list)

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.1)

        try:
            s.connect((config["sut-info"]["host"], config["sut-info"]["port"]))
        except ConnectionRefusedError:
            print('socket connect fail...retrying')

        for pair in pkt_and_response_list:
            (pkt_constraint, response_constraint) = pair.items()[0]
            pkt = Packet_Generator.gain_packet(pkt_constraint)
            pkt_bytearray = bytearray.fromhex(pkt)
            response_pkt = send_and_ret_response(s, pkt_bytearray)
            response_parser_result = self.parse_ack_packet(response_constraint, response_pkt)
            self.multi_arm_bandit(response_parser_result)

    def multi_arm_bandit(self, response_parser_result):
        pass


class Packet_Generator:
    def __init__(self):
        self.seed_pool = Seeds_Pool()

    @classmethod
    def select_seed(cls, packet_name):
        return {}

    @classmethod
    def mutator(cls, parameter_dict, constraint):
        return parameter_dict

    @classmethod
    def gain_packet(cls, constraint):
        # 根据参数进行修改或变异
        if constraint["Mode"] is "compliance":
            packet_name = constraint["PacketInfo"]
            parameter_dict = cls.select_seed(packet_name)
        else:
            packet_name = constraint["PacketInfo"]["PacketName"]
            parameter_dict = cls.select_seed(packet_name)
            # 根据约束条件进行变异
            parameter_dict = cls.mutator(parameter_dict, constraint)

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


if __name__ == "__main__":
    # IPM = MQTT_Interprocedual()
    # IPM.build_interprocedual_model("./sequence_constraint.json")
    # construct_packet(IPM)

    # result = parse_ack_packet("323000102f646576696365732f6d652f7374616511a67b226d7367223a2022746869732069732061207061796c6f6164227d")
    # pprint(result)
    Fuzzer = MQSpecFuzzer()
    Fuzzer.generate_interaction_sequence()