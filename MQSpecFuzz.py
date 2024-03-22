from libs.IPM_Packet import MQTT_Interprocedual
from mqtt_coder import *
from mqtt_decoder.mqtt_decoder import decode_mqtt_packet
from libs.Seed_Selection import Seeds_Pool
import json
from pprint import pprint


class MQSpecFuzzer:
    def __init__(self):
        self.ipm_obj = MQTT_Interprocedual()
        self.ipm_obj.build_interprocedual_model("./sequence_constraint.json")
        self.seed_pool = Seeds_Pool()

    def construct_packet(self, ipm_obj):
        trigger_obj_list = ipm_obj.generate_mqtt_sequence()
        for phase_list in trigger_obj_list:
            for trigger_obj in phase_list:
                constraint = trigger_obj.get_trigger()
                pprint(constraint)

    def generate_snd_packet(self, packetname, constraint):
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
        pass

    def parse_ack_packet(hex_str):
        parse_result = decode_mqtt_packet(hex_str)



if __name__ == "__main__":
    # IPM = MQTT_Interprocedual()
    # IPM.build_interprocedual_model("./sequence_constraint.json")
    # construct_packet(IPM)

    # result = parse_ack_packet("323000102f646576696365732f6d652f7374616511a67b226d7367223a2022746869732069732061207061796c6f6164227d")
    # pprint(result)
    pass