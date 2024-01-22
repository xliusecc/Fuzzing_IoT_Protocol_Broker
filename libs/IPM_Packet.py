import graphviz
import json

# from .Packet_Tagging import MQTT_PUBLISH, MQTT_PUBACK, MQTT_PUBREC, MQTT_PUBREL, MQTT_PUBCOMP, Phase_Exit
try:
    from libs.Packet_Tagging import Phase_Init, MQTT_Triger, \
                                    MQTT_CONNECT, MQTT_CONNACK, MQTT_AUTH, \
                                    MQTT_PUBLISH, MQTT_PUBACK, MQTT_PUBREC, MQTT_PUBREL, MQTT_PUBCOMP, \
                                    MQTT_SUBSCRIBE, MQTT_SUBACK, MQTT_UNSUBSCRIBE, MQTT_UNSUBACK, \
                                    MQTT_PINGREQ, MQTT_PINGRESP, MQTT_DISCONNECT, \
                                    Phase_Exit, Phase_CCASP
except ModuleNotFoundError:
    import sys
    import os

    # 获取当前脚本所在的目录
    current_dir = os.path.dirname(os.path.abspath(__file__))

    # 将项目根目录添加到sys.path
    project_root = os.path.join(current_dir, "..")
    sys.path.append(project_root)
    
    from libs.Packet_Tagging import Phase_Init, MQTT_Triger, \
                                    MQTT_CONNECT, MQTT_CONNACK, MQTT_AUTH, \
                                    MQTT_PUBLISH, MQTT_PUBACK, MQTT_PUBREC, MQTT_PUBREL, MQTT_PUBCOMP, \
                                    MQTT_SUBSCRIBE, MQTT_SUBACK, MQTT_UNSUBSCRIBE, MQTT_UNSUBACK, \
                                    MQTT_PINGREQ, MQTT_PINGRESP, MQTT_DISCONNECT, \
                                    Phase_Exit, Phase_CCASP


MQTT_Phases = {
    "Connect": ["Connect", "Connack", "AUTH"],
    "Publish": ["PUBLISH", "PUBACK", "PUBRECL", "PUBREL", "PUBCOMP"],
    "Subscribe": ["SUBSCRIBE", "SUBACK"],
    "Unsubscribe": ["UNSUBSCRIBE", "UNSUBACK"],
    "Disconnect": ["DISCONNECT"],
    "Ping": ["PINGREQ", "PINGRESP"]
}

MQTT_Packet ={
    "CONNECT": MQTT_CONNECT,
    "CONNACK": MQTT_CONNACK,
    "AUTH": MQTT_AUTH,
    "PUBLISH": MQTT_PUBLISH,
    "PUBACK": MQTT_PUBACK,
    "PUBREC": MQTT_PUBREC,
    "PUBREL": MQTT_PUBREL,
    "PUBCOMP": MQTT_PUBCOMP,
    "SUBSCRIBE": MQTT_SUBSCRIBE,
    "SUBACK": MQTT_SUBACK,
    "UNSUBSCRIBE": MQTT_UNSUBSCRIBE,
    "UNSUBACK": MQTT_UNSUBACK,
    "PINGREQ": MQTT_PINGREQ,
    "PINGRESP": MQTT_PINGRESP,
    "DISCONNECT": MQTT_DISCONNECT
}


# 基本模型主要定义：
# 不通过Qos下的状态转换
# 节点：不同Qos的数据包【参数未初始化】
# 转换：只有1种合规的转换
class Basic_Phase_Model:
    def __init__(self):
        self.states = {}
        self.triggers = {}
        self.transitions = {}
        self.current_state = None

    def add_state(self, state):
        self.states[state.state_name()] = state

    # def add_transition(self, from_state, to_state):
    #     if from_state.mode == to_state.mode == "compliance":
    #         triger_obj = MQTT_Triger(qos=to_state.qos, mode="compliance")
    #         trigger_name = triger_obj.trigger_name()

    #     if from_state not in self.transitions:
    #         self.transitions[from_state] = {}
    #     self.transitions[from_state][trigger_name] = to_state

    #     self.triggers[trigger_name] = triger_obj

    def add_transition(self, from_state, to_state, qos=None, constraint=None):
        if qos is None:
            qos = to_state.qos

        if constraint is None:
            mode = "compliance"
            triger_num = None
        else:
            mode = "mutated"
            MQTT_Triger.triger_num += 1
            triger_num = MQTT_Triger.triger_num
        
        triger_obj = MQTT_Triger(qos=qos, mode=mode, constraint=constraint, triger_num=triger_num)

        if from_state not in self.transitions:
            self.transitions[from_state] = {}
        self.transitions[from_state][triger_obj.trigger_name()] = to_state

        self.triggers[triger_obj.trigger_name()] = triger_obj

    def set_state(self, state_name):
        if state_name in self.states:
            self.current_state = self.states[state_name]
        else:
            print(f"State '{state_name}' does not exist.")

    def trigger(self, trigger):
        # print(self.current_state.state_name())
        if self.current_state and trigger in self.transitions[self.current_state.state_name()]:
            next_state = self.transitions[self.current_state.state_name()][trigger]
            self.set_state(next_state)
        else:
            print(f"Invalid transition for trigger '{trigger}' in current state '{self.current_state.state_name()}'.")
    
    def generate_dot_file(self, filename='state_machine'):
        dot = graphviz.Digraph(comment='State Machine')

        # Add states
        for state_name, state in self.states.items():
            dot.node(state_name, label=state_name, color='yellow', style='filled')

        # Add transitions
        for from_state, triggers in self.transitions.items():
            for trigger, to_state in triggers.items():
                dot.edge(from_state.state_name(), to_state.state_name(), label=trigger, color='green')

        # Save to file
        dot.render(filename, format='png', cleanup=True)


class MQTT_Auth_Phase(Basic_Phase_Model):
    def __init__(self):
        super().__init__()

        self.Init_Phase = Phase_Init()
        self.Exist_Phase = Phase_Exit()
        self.CONNECT = MQTT_CONNECT()
        self.CONNACK = MQTT_CONNACK()
        self.CCASP = Phase_CCASP()

    def get_packet(self, packet_name):
        if packet_name == "CONNECT":
            return self.CONNECT
        elif packet_name == "CONNACK":
            return self.CONNACK
        elif packet_name == "CCASP":
            return self.CCASP
        else:
            return -1


class MQTT_PING_Phase(Basic_Phase_Model):
    def __init__(self):
        super().__init__()

        self.Init_Phase = Phase_Init()
        self.Exist_Phase = Phase_Exit()
        self.PINGREQ = MQTT_PINGREQ()
        self.PINGRESP = MQTT_PINGRESP()
        self.CCASP = Phase_CCASP()

        self.add_state(self.Init_Phase)
        self.add_state(self.PINGREQ)
        self.add_state(self.PINGRESP)
        self.add_state(self.Exist_Phase)
        self.add_transition(self.Init_Phase, self.PINGREQ)
        self.add_transition(self.PINGREQ, self.PINGRESP)
        self.add_transition(self.PINGRESP, self.Exist_Phase)

    def get_packet(self, packet_name):
        if packet_name == "PINGREQ":
            return self.PINGREQ
        elif packet_name == "PINGRESP":
            return self.PINGRESP
        elif packet_name == "CCASP":
            return self.CCASP
        else:
            return -1


class MQTT_Publish_Phase(Basic_Phase_Model):
    def __init__(self) -> None:
        super().__init__()
        # self.qos = qos

        self.Init_Phase = Phase_Init()
        self.Exist_Phase = Phase_Exit()
        self.PUBLISH = MQTT_PUBLISH()
        self.PUBACK = MQTT_PUBACK()
        self.PUBREC = MQTT_PUBREC()
        self.PUBREL = MQTT_PUBREL()
        self.PUBCOMP = MQTT_PUBCOMP()
        self.CCASP = Phase_CCASP()

        self.add_state(self.Init_Phase)
        # if qos == 0:
        self.add_state(self.PUBLISH)
        self.add_state(self.Exist_Phase)
        self.add_transition(self.Init_Phase, self.PUBLISH, qos=0)
        self.add_transition(self.PUBLISH, self.Exist_Phase, qos=0)
        # elif qos == 1:
        self.add_state(self.PUBACK)
  
        self.add_transition(self.Init_Phase, self.PUBLISH, qos=1)
        self.add_transition(self.PUBLISH, self.PUBACK, qos=1)
        self.add_transition(self.PUBACK, self.Exist_Phase, qos=1)
        # elif qos == 2:
        self.add_state(self.PUBREC)
        self.add_state(self.PUBREL)
        self.add_state(self.PUBCOMP)

        self.add_transition(self.Init_Phase, self.PUBLISH, qos=2)
        self.add_transition(self.PUBLISH, self.PUBREC, qos=2)
        self.add_transition(self.PUBREC, self.PUBREL, qos=2)
        self.add_transition(self.PUBREL, self.PUBCOMP, qos=2)
        self.add_transition(self.PUBCOMP, self.Exist_Phase, qos=2)

    def get_packet(self, packet_name):
        if packet_name == "PUBLISH":
            return self.PUBLISH
        elif packet_name == "PUBACK":
            return self.PUBACK
        elif packet_name == "PUBREC":
            return self.PUBREC
        elif packet_name == "PUBREL":
            return self.PUBREL
        elif packet_name == "PUBCOMP":
            return self.PUBCOMP
        elif packet_name == "CCASP":
            return self.CCASP
        else:
            return -1
    

class MQTT_Subscribe_Phase(Basic_Phase_Model):
    def __init__(self):
        super().__init__()

        self.Init_Phase = Phase_Init()
        self.Exist_Phase = Phase_Exit()
        self.SUBSCRIBE = MQTT_SUBSCRIBE()
        self.SUBACK = MQTT_SUBACK()
        self.CCASP = Phase_CCASP()

        self.add_state(self.Init_Phase)
        self.add_state(self.SUBSCRIBE)
        self.add_state(self.SUBACK)
        self.add_state(self.Exist_Phase)
        self.add_transition(self.Init_Phase, self.SUBSCRIBE, qos=0)
        self.add_transition(self.SUBSCRIBE, self.Exist_Phase, qos=0)

        self.add_transition(self.Init_Phase, self.SUBSCRIBE, qos=1)
        self.add_transition(self.SUBSCRIBE, self.SUBACK, qos=1)
        self.add_transition(self.SUBACK, self.Exist_Phase, qos=1)

        self.add_transition(self.Init_Phase, self.SUBSCRIBE, qos=2)
        self.add_transition(self.SUBSCRIBE, self.SUBACK, qos=2)
        self.add_transition(self.SUBACK, self.Exist_Phase, qos=2)

    def get_packet(self, packet_name):
        if packet_name == "SUBSCRIBE":
            return self.SUBSCRIBE
        elif packet_name == "SUBACK":
            return self.SUBACK
        elif packet_name == "CCASP":
            return self.CCASP 
        else:
            return -1


class MQTT_Unsubscribe_Phase(Basic_Phase_Model):
    def __init__(self):
        super().__init__()

        self.Init_Phase = Phase_Init()
        self.Exist_Phase = Phase_Exit()
        self.UNSUBSCRIBE = MQTT_UNSUBSCRIBE()
        self.UNSUBACK = MQTT_UNSUBACK()
        self.CCASP = Phase_CCASP()

        self.add_state(self.Init_Phase)
        self.add_state(self.UNSUBSCRIBE)
        self.add_state(self.Exist_Phase)
        self.add_transition(self.Init_Phase, self.UNSUBSCRIBE, qos=0)
        self.add_transition(self.UNSUBSCRIBE, self.UNSUBACK, qos=0)
        self.add_transition(self.UNSUBACK, self.Exist_Phase, qos=0)

        self.add_transition(self.Init_Phase, self.UNSUBSCRIBE, qos=1)
        self.add_transition(self.UNSUBSCRIBE, self.UNSUBACK, qos=1)
        self.add_transition(self.UNSUBACK, self.Exist_Phase, qos=1)

        self.add_transition(self.Init_Phase, self.UNSUBSCRIBE, qos=2)
        self.add_transition(self.UNSUBSCRIBE, self.UNSUBACK, qos=2)
        self.add_transition(self.UNSUBACK, self.Exist_Phase, qos=2)

    def get_packet(self, packet_name):
        if packet_name == "UNSUBSCRIBE":
            return self.UNSUBSCRIBE
        elif packet_name == "UNSUBACK":
            return self.UNSUBACK
        elif packet_name == "CCASP":
            return self.CCASP
        else:
            return -1


# class MQTT_Temp(Basic_Phase_Model):
#     def __init__(self):
#         super().__init__()

#         self.Init_Phase = Phase_Init()
#         self.Exist_Phase = Phase_Exit()
#         SUBSCRIBE = MQTT_SUBSCRIBE(qos=0)
#         SUBACK = MQTT_SUBACK()

#         self.add_state(self.Init_Phase)
#         self.add_state(SUBSCRIBE)
#         self.add_state(self.Exist_Phase)
#         self.add_transition_2(self.Init_Phase, SUBSCRIBE, 0)
#         self.add_transition_2(SUBSCRIBE, SUBACK, 0)
#         self.add_transition_2(SUBACK, self.Exist_Phase, 0)

#         self.add_state(SUBSCRIBE)
#         self.add_transition_2(self.Init_Phase, SUBSCRIBE, 1)
#         self.add_transition_2(SUBSCRIBE, SUBACK, 1)
#         self.add_transition_2(SUBACK, self.Exist_Phase, 1)

#         self.add_state(SUBSCRIBE)
#         self.add_transition_2(self.Init_Phase, SUBSCRIBE, 2)
#         self.add_transition_2(SUBSCRIBE, SUBACK, 2)
#         self.add_transition_2(SUBACK, self.Exist_Phase, 2)


def load_sequence_constraint(constraint_path='./sequence_constraint.json'):
    with open(constraint_path) as f:
        constraint = json.load(f)
    return constraint


def trigger_parser(constraints, phase_dict):

    # 识别Phase
    phase = []
    for constraint in constraints:
        packetname = constraint["PacketInfo"]["PacketName"]
        for key, value in MQTT_Phases.items():
            if packetname in value:
                phase.append(key)
                break
    
    if len(set(phase)) == 1:
        phase_name = phase[0]
        phase_obj = phase_dict[phase_name]
        for index in range(len(constraints)-1):
            if constraints[index]["Action"] == "SendingPacket" and constraints[index+1]["Action"] == "SendingPacket":
                from_state = constraints[index]["PacketInfo"]["PacketName"]
                to_state = constraints[index+1]["PacketInfo"]["PacketName"]
                qos = constraints[index]["Qos"]
                constraint = {}
                if "ParameterName" in constraints[index]["PacketInfo"]:
                    constraint["ParameterName"] = constraints[index]["PacketInfo"]["ParameterName"]
                if "Preperty" in constraints[index]["PacketInfo"]:
                    constraint["Preperty"] = constraints[index]["PacketInfo"]["Preperty"]
                if "Constraint" in constraints[index]["PacketInfo"]:
                    constraint["Constraint"] = constraints[index]["PacketInfo"]["Constraint"]

                if constraint == {}:
                    phase_obj.add_transition(phase_obj.get_packet(from_state), phase_obj.get_packet(to_state), qos = qos)
                else:
                    phase_obj.add_transition(phase_obj.get_packet(from_state), phase_obj.get_packet(to_state), qos = qos, constraint=constraint)

            elif constraint[index]["Action"] == "SendingPacket" and constraints[index+1]["Action"] == "CCASP":
                from_state = constraints[index]["PacketInfo"]["PacketName"]
                to_state = "CCASP"
                qos = constraints[index]["Qos"]
                constraint = {}
                if "ParameterName" in constraints[index]["PacketInfo"]:
                    constraint["ParameterName"] = constraints[index]["PacketInfo"]["ParameterName"]
                if "Preperty" in constraints[index]["PacketInfo"]:
                    constraint["Preperty"] = constraints[index]["PacketInfo"]["Preperty"]
                if "Constraint" in constraints[index]["PacketInfo"]:
                    constraint["Constraint"] = constraints[index]["PacketInfo"]["Constraint"]

                if constraint == {}:
                    phase_obj.add_transition(phase_obj.get_packet(from_state), phase_obj.get_packet(to_state), qos = qos)
                else:
                    phase_obj.add_transition(phase_obj.get_packet(from_state), phase_obj.get_packet(to_state), qos = qos, constraint=constraint)
            
            elif constraint[index]["Action"] == "SendingPacket" and constraints[index+1]["Action"] == "NewProcess":
                from_state = constraints[index]["PacketInfo"]["PacketName"]
                to_state = constraints[index+1]["PacketInfo"]["PacketName"]
                qos = constraints[index]["Qos"]
                constraint = {}
                if "ParameterName" in constraints[index]["PacketInfo"]:
                    constraint["ParameterName"] = constraints[index]["PacketInfo"]["ParameterName"]
                if "Preperty" in constraints[index]["PacketInfo"]:
                    constraint["Preperty"] = constraints[index]["PacketInfo"]["Preperty"]
                if "Constraint" in constraints[index]["PacketInfo"]:
                    constraint["Constraint"] = constraints[index]["PacketInfo"]["Constraint"]

                if constraint == {}:
                    phase_obj.add_transition(phase_obj.get_packet(from_state), phase_obj.get_packet(to_state), qos = qos)
                else:
                    phase_obj.add_transition(phase_obj.get_packet(from_state), phase_obj.get_packet(to_state), qos = qos, constraint=constraint)
    else:
        phase_name = phase

    # 解析单Phase的Constraint
    ## 获取节点名称
    
    ## 获取数据包，对应的参数，Qos
    

if __name__ == "__main__":

    phase_dict ={
        "Connect": MQTT_Auth_Phase(),
        "Publish": MQTT_Publish_Phase(),
        "Subscribe": MQTT_Subscribe_Phase(),
        "Unsubscribe": MQTT_Unsubscribe_Phase(),
        "Disconnect": MQTT_Auth_Phase(),
        "Ping": MQTT_PING_Phase()
    }
    # # 创建状态机
    # my_state_machine1 = MQTT_Publish_Phase()

    # # 生成.dot文件
    # my_state_machine1.generate_dot_file('state_machine1')
    # my_state_machine2 = MQTT_Subscribe_Phase()
    # my_state_machine2.generate_dot_file('state_machine2')
    # my_state_machine3 = MQTT_Unsubscribe_Phase()
    # my_state_machine3.generate_dot_file('state_machine3')
    # my_state_machine4 = MQTT_Temp()
    # my_state_machine4.generate_dot_file('state_machine4')
    pass