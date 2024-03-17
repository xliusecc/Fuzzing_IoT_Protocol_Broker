# from mqtt_coder.connect import Connect
# from mqtt_coder.connack import Connack
# from mqtt_coder.publish import Publish
# from mqtt_coder.puback import Puback
# from mqtt_coder.pubrec import Pubrec
# from mqtt_coder.pubrel import Pubrel
# from mqtt_coder.pubcomp import Pubcomp
# from mqtt_coder.subscribe import Subscribe
# from mqtt_coder.suback import Suback
# from mqtt_coder.unsubscribe import Unsubscribe
# from mqtt_coder.unsuback import Unsuback
# from mqtt_coder.pingreq import Pingreq
# from mqtt_coder.pingresp import Pingresp
# from mqtt_coder.disconnect import Disconnect
# from mqtt_coder.auth import Auth

# from libs.Specification_Parser import *

import json
# import random
# from func_timeout import func_set_timeout
# import pydot
# import binascii

def load_config(config_path='../config.json'):
    with open(config_path) as f:
        config = json.load(f)
    return config

def load_parameter_json(parameter_path='./parameter.json'):
    with open(parameter_path) as f:
        parameter = json.load(f)
    return parameter

config = load_config()

class MQTT_PACKET:
    def __init__(self) -> None:
        self.protocol_version = None
        self.protocol_host = config["sut-info"]["host"]
        self.protocol_port = config["sut-info"]["port"]
        self.qos = None

        self.action_obj = None   # CLIENT/SERVER
        self.mode = "compliance"   # compliance/mutated
        self.mutated_parameters = {}

        self.tagging = None

        self.constraints = None

    def state_name(self):
        name = ''
        if self.action_obj is not None:
            name += f'{self.action_obj}\n'
        name += self.__class__.__name__
        # name += str(self.qos)
        # if self.mutated_parameters is not None:
        #     for key, value in self.mutated_parameters.items():
        #         name += f'\n{key}:{value}'
        if self.constraints is not None:
            for key, value in self.constraints.items():
                name += f'\n{key}:{value}'
        return name

    def load_constraints(self, constraints):
        self.constraints = constraints


class Phase_Init(MQTT_PACKET):
    def state_name(self):
        return "Phase_Init"


class Phase_Exit(MQTT_PACKET):
    def state_name(self):
        return "Phase_Exit"


class Any_Packet(MQTT_PACKET):
    def state_name(self):
        return "Any"


class Phase_CCASP(MQTT_PACKET):
    def state_name(self):
        return "Phase_CCASP"


class MQTT_Triger(MQTT_PACKET):
    trigger_num = 0
    def __init__(self, qos=0, mode="compliance", constraint=None, triger_num=None, constraint_token=None):
        super().__init__()
        self.qos = qos
        self.constraint = constraint
        self.constraint_token = constraint_token
        self.trigger_num = triger_num
        self.mode = mode   # compliance/mutated
        self.set_name()

        if mode == "compliance":
            self.priority = config["mutation-settings"]["trigger_priority"]["compliance"]
        else:
            self.priority = config["mutation-settings"]["trigger_priority"]["mutated"]

    def set_name(self):
        name = f'{self.constraint_token}\n'
        self.name = f'{self.trigger_num}\n' + name + 'Qos:' + str(self.qos)
        if self.constraint is not None:
            if isinstance(self.constraint, dict):
                for key, value in self.constraint.items():
                    self.name += f'\n{key}:{value}'
            elif isinstance(self.constraint, list):
                for con in self.constraint:
                    for key, value in con.items():
                        self.name += f'\n{key}:{value}'
                    self.name += '\n'
        else:
            self.name += ('\n' + (self.mode))

    def trigger_name(self):
        return self.name

    def trigger_parser(self):
        # 如果为合规边，返回None，否则返回解析后的数据包约束
        pass


class Phase_Triger(MQTT_PACKET):
    trigger_num = 0
    def __init__(self, name='phase_to_phase', source_packet_constraint=None, dist_packet_constraint=None):  # or phase_to_packet
        super().__init__()
        self.mode = name
        self.source_packet_constraint = source_packet_constraint
        self.dist_packet_constraint = dist_packet_constraint
        if name == "phase_to_phase":
            self.name = name + str(Phase_Triger.trigger_num)
            self.priority = config["mutation-settings"]["trigger_priority"]["phase_to_phase"]
        else:
            self.name = name + str(Phase_Triger.trigger_num)

            for key, value in source_packet_constraint.items():
                self.name += f'\n{key}:{value}'
            for key, value in dist_packet_constraint.items():
                self.name += f'\n{key}:{value}'

            self.priority = config["mutation-settings"]["trigger_priority"]["phase_to_packet"]

    def trigger_name(self):
        return self.name


class MQTT_CONNECT(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_CONNACK(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_AUTH(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_PUBLISH(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_PUBACK(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_PUBREC(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_PUBREL(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_PUBCOMP(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_SUBSCRIBE(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_SUBACK(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_UNSUBSCRIBE(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_UNSUBACK(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_PINGREQ(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_PINGRESP(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_DISCONNECT(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj


class MQTT_PACKETS_PHASE(MQTT_PACKET):
    def __init__(self, packet_phase_obj):
        super().__init__()
        self.packet_phase_obj = packet_phase_obj

    def state_name(self):
        # 获取对象所属的类
        return type(self.packet_phase_obj).__name__

    def get_phase(self):
        return self.packet_phase_obj