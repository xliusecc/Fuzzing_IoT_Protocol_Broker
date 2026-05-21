import json

try:
    from libs.config import ConfigManager
except ModuleNotFoundError:  # pragma: no cover - fallback for direct script execution
    from config import ConfigManager
# import random
# from func_timeout import func_set_timeout
# import pydot
# import binascii

# def load_config(config_path='./config.json'):
#     with open(config_path) as f:
#         config = json.load(f)
#     return config

# 获取单例实例
config_manager = ConfigManager()
# 获取配置
config = config_manager.get_config()


def canonical_object(obj):
    """Normalize MQTT actor names used by generated constraints."""
    if obj is None:
        return None
    obj_upper = str(obj).upper()
    if obj_upper in {"CLIENT", "SERVER"}:
        return obj_upper
    return obj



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

class Phase_StopSending(MQTT_PACKET):
    def state_name(self):
        return "Phase_StopSending"


class MQTT_Triger(MQTT_PACKET):
    trigger_num = 0
    def __init__(self, qos=None, mode="compliance", sending_obj=None, to_state=None, constraint=None, triger_num=None, constraint_token=None):
        super().__init__()
        self.qos = qos
        self.constraint = constraint
        self.constraint_token = constraint_token
        self.trigger_num = triger_num
        self.mode = mode   # compliance/mutated
        if self.mode == "compliance":
            self.begin_constraint_flag = True
        else:
            self.begin_constraint_flag = False

        self.to_state = to_state

        if to_state.state_name() != "Phase_Exit":
            if sending_obj is None:
                if "Object" in self.constraint:
                    self.action_obj = canonical_object(self.constraint["Object"])
                elif self.constraint["PacketName"] in ["PUBLISH", "PUBREL", "SUBSCRIBE", "UNSUBSCRIBE", "CONNECT", "DISCONNECT", "PINGREQ"]:
                    self.action_obj = "CLIENT"
                elif self.constraint["PacketName"] in ["CONNACK", "PUBACK", "PUBREC", "PUBCOMP", "SUBACK", "UNSUBACK", "PINGRESP"]:
                    self.action_obj = "SERVER"
                else:
                    self.action_obj = None
            else:
                self.action_obj = canonical_object(sending_obj)

        # setting qos form constraint
        # if self.constraint is not None:
        #     try:
        #         if isinstance(self.constraint, list):
        #             self.qos = self.constraint[0]["Qos"]
        #         elif isinstance(self.constraint, dict):
        #             self.qos = self.constraint["Qos"]
        #         else:
        #             self.qos = None
        #     except KeyError:
        #         self.qos = "Any"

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

    def get_trigger_constraint(self):
        if self.mode == "compliance":
            if self.to_state.state_name() == "Phase_Exit":
                return {}
            else:
                return {
                        "Object": self.action_obj,
                        "Mode": self.mode,
                        "Qos": self.qos,
                        "PacketInfo": self.to_state.get_packetname()
                        # "PacketInfo": self.to_state
                    }
        else:
            constraint = self.constraint.copy()
            del constraint["Object"]
            # del constraint[""]
            return {
                "Object": self.action_obj,
                "Mode": self.mode,
                "Qos": self.qos,
                "PacketInfo": constraint
            }


class Phase_Triger(MQTT_PACKET):
    trigger_num = 0
    def __init__(self, name='phase_to_phase', source_packet_constraint=None, dist_packet_constraint=None,
                 constraint_token=None):  # or phase_to_packet
        super().__init__()
        self.mode = name
        self.source_packet_constraint = source_packet_constraint
        self.dist_packet_constraint = dist_packet_constraint
        self.constraint_token = constraint_token
        if name == "phase_to_phase":
            self.name = name + str(Phase_Triger.trigger_num)
            self.priority = config["mutation-settings"]["trigger_priority"]["phase_to_phase"]
        else:
            self.name = name + str(Phase_Triger.trigger_num)
            if constraint_token is not None:
                self.name += f'\nconstraint_token:{constraint_token}'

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

    def get_packetname(self):
        return "CONNECT"


class MQTT_CONNACK(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "CONNACK"


class MQTT_AUTH(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "AUTH"


class MQTT_PUBLISH(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "PUBLISH"


class MQTT_PUBACK(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "PUBACK"


class MQTT_PUBREC(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "PUBREC"


class MQTT_PUBREL(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "PUBREL"


class MQTT_PUBCOMP(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "PUBCOMP"


class MQTT_SUBSCRIBE(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "SUBSCRIBE"


class MQTT_SUBACK(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "SUBACK"


class MQTT_UNSUBSCRIBE(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "UNSUBSCRIBE"


class MQTT_UNSUBACK(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "UNSUBACK"


class MQTT_PINGREQ(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "PINGREQ"


class MQTT_PINGRESP(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="SERVER"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "PINGRESP"


class MQTT_DISCONNECT(MQTT_PACKET):
    def __init__(self, parameters=None, action_obj="CLIENT"):
        super().__init__()
        self.parameters = parameters
        self.action_obj = action_obj

    def get_packetname(self):
        return "DISCONNECT"

class MQTT_PACKETS_PHASE(MQTT_PACKET):
    def __init__(self, packet_phase_obj):
        super().__init__()
        self.packet_phase_obj = packet_phase_obj

    def state_name(self):
        # 获取对象所属的类
        return type(self.packet_phase_obj).__name__

    def get_phase(self):
        return self.packet_phase_obj
