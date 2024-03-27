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

    def generate_snd_packet(self, packet_name, constraint):
        """
        Constraint Format:
        {'Mode': 'compliance',
         'Object': 'CLIENT',
         'PacketInfo': 'UNSUBSCRIBE',
         'Qos': 2}
         {'Mode': 'mutated',
         'Object': 'SERVER',
         'PacketInfo': {'Constrain': ['=', ['PUBREL', 'Packet_Identifier']],
                        'PacketName': 'PUBCOMP',
                        'ParameterName': 'Packet_Identifier',
                        'Property': 'Relation'},
         'Qos': 2}
        """
        if constraint["Mode"] == "comliance":
            packet_name = Packet_Generator.gain_packet(constraint["PacketInfo"], {})

    def parse_ack_packet(self, constraint, packet_name):
        """
        parse_result = decode_mqtt_packet(hex_str)
        """
        pass

    def start_fuzzing(self):
        phase_list = self.generate_interaction_sequence()
        for in_phase_list in phase_list:
            for trigger_obj in in_phase_list:
                constraint = trigger_obj.get_trigger_constraint()
                if constraint['Mode'] == 'compliance':
                    packet_name = constraint['PacketInfo']
                    self.generate_snd_packet(packet_name, constraint)
                elif constraint['Mode'] == 'mutated':
                    packet_name = constraint['PacketInfo']['PacketName']
                    self.generate_snd_packet(packet_name, constraint)
                    self.parse_ack_packet(constraint, packet_name)


class Packet_Generator:
    def __init__(self, packet_name, packet_parameters):
        self.seed_pool = Seeds_Pool()

    def select_parameters(self):
        pass

    @classmethod
    def gain_packet(self, packet_name, parameter_dict):
        if packet_name == "CONNECT":
            return connect.Connect("state_fuzz", parameter_dict).toString()
        elif packet_name == "PUBLISH":
            return publish.Publish("state_fuzz", parameter_dict).toString()
        elif packet_name == "SUBSCRIBE":
            return subscribe.Subscribe("state_fuzz", parameter_dict).toString()
        elif packet_name == "UNSUBSCRIBE":
            return unsubscribe.Unsubscribe("state_fuzz", parameter_dict).toString()
        elif packet_name == "PINGREQ":
            return pingreq.Pingreq()
        elif packet_name == "DISCONNECT":
            return disconnect.Disconnect()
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