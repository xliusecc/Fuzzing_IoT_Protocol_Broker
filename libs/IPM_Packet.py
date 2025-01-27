import random
import graphviz
import json
import string
from pprint import pprint

# from .Packet_Tagging import MQTT_PUBLISH, MQTT_PUBACK, MQTT_PUBREC, MQTT_PUBREL, MQTT_PUBCOMP, Phase_Exit
try:
    from libs.Packet_Tagging import Phase_Init, MQTT_Triger, \
    MQTT_CONNECT, MQTT_CONNACK, MQTT_AUTH, \
    MQTT_PUBLISH, MQTT_PUBACK, MQTT_PUBREC, MQTT_PUBREL, MQTT_PUBCOMP, \
    MQTT_SUBSCRIBE, MQTT_SUBACK, MQTT_UNSUBSCRIBE, MQTT_UNSUBACK, \
    MQTT_PINGREQ, MQTT_PINGRESP, MQTT_DISCONNECT, \
    Phase_Exit, Phase_CCASP, MQTT_PACKETS_PHASE, Phase_Triger, Any_Packet, Phase_StopSending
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
                                    Phase_Exit, Phase_CCASP, MQTT_PACKETS_PHASE, Phase_Triger, Any_Packet


MQTT_Phases = {
    "Connect": ["MQTT_CONNECT", "MQTT_CONNACK", "MQTT_AUTH"],
    "Publish": ["MQTT_PUBLISH", "MQTT_PUBACK", "MQTT_PUBREC", "MQTT_PUBREL", "MQTT_PUBCOMP"],
    "Subscribe": ["MQTT_SUBSCRIBE", "MQTT_SUBACK"],
    "Unsubscribe": ["MQTT_UNSUBSCRIBE", "MQTT_UNSUBACK"],
    "Disconnect": ["MQTT_DISCONNECT"],
    "Ping": ["MQTT_PINGREQ", "MQTT_PINGRESP"]
}

def get_mqtt_phase(message_type):
    for phase, types in MQTT_Phases.items():
        if message_type in types:
            return phase
    return "Unknown"

def generate_token():
    # 生成包含大小写字母和数字的所有可用字符
    alphabet = string.ascii_letters + string.digits
    # 生成一个随机的长度为10的token
    token = ''.join(random.choice(alphabet) for i in range(10))
    return token

def dict_pprint(dict):
    if isinstance(dict, list):
        return str(dict)
    if dict is None:
        return str(dict)
    # 将dict转化为string，每组键值对占一行
    optimized_str = ""
    for key, value in dict.items():
        optimized_str += f"{key}: {value}\n"
    return optimized_str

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
        self.in_phase_qos = None

    def print_model_information(self):
        """
        打印模型信息: 边的数量，节点数量，触发器数量
        """
        print(f"Number of states: {len(self.states)}")
        print(f"Number of triggers: {len(self.triggers)}")

        # 判断trigger有多少trigger的mode属性为mutated
        mutated_trigger_count = 0
        for trigger_name, trigger_obj in self.triggers.items():
            if trigger_obj.mode == "mutated":
                mutated_trigger_count += 1

        print(f"Number of constraint triggers: {mutated_trigger_count}")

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

    def add_transition(self, from_state, to_state, qos=None, constraint=None, constraint_token=None):
        if qos is None:
            qos = to_state.qos

        if constraint is None:
            mode = "compliance"
            # triger_num = None
        else:
            mode = "mutated"

        MQTT_Triger.trigger_num += 1
        trigger_num = MQTT_Triger.trigger_num
        
        trigger_obj = MQTT_Triger(qos=qos, mode=mode, sending_obj=to_state.action_obj, to_state=to_state, constraint=constraint, triger_num=trigger_num, constraint_token=constraint_token)

        if from_state not in self.transitions:
            self.transitions[from_state] = {}
        self.transitions[from_state][trigger_obj.trigger_name()] = to_state

        self.triggers[trigger_obj.trigger_name()] = trigger_obj

        return trigger_obj

    def set_state(self, state_name):
        if state_name in self.states:
            self.current_state = self.states[state_name]
        else:
            print(f"State '{state_name}' does not exist.")

    def trigger(self, trigger):
        # print(self.current_state.state_name())
        print(trigger.trigger_name())
        if self.current_state and trigger.trigger_name() in self.transitions[self.current_state]:
            next_state = self.transitions[self.current_state][trigger.trigger_name()]
            self.set_state(next_state.state_name())
        else:
            print(f"Invalid transition for trigger '{trigger}' in current state '{self.current_state.state_name()}'.")

    def get_trigger(self, state_name):
        """
        获得当前状态的所有触发器（出向边）
        """
        return self.transitions[state_name]
    
    def generate_dot_file(self, filename='state_machine'):
        dot = graphviz.Digraph(comment='State Machine')

        # Add states
        for state_name, state in self.states.items():
            dot.node(state_name, label=state_name, color='yellow', style='filled')

        # Add transitions
        for from_state, triggers in self.transitions.items():
            for trigger, to_state in triggers.items():
                trigger_obj = self.triggers[trigger]
                # try:
                #     if trigger_obj.constraint == "compliance":
                #         dot.edge(from_state.state_name(), to_state.state_name(), label=trigger_obj.constraint, color='green')
                #     else:
                #         dot.edge(from_state.state_name(), to_state.state_name(), label=trigger_obj.constraint, color='red')
                # except:
                #     print(from_state)
                #     print(to_state)
                #     print(trigger)
                #     print(trigger_obj.constraint)
                #     exit(1)
                if trigger_obj.mode == "compliance":
                    dot.edge(from_state.state_name(), to_state.state_name(), label=str(trigger_obj.trigger_num) + "\n" + str(trigger_obj.constraint_token) + "\n" + f"QoS: {str(trigger_obj.qos)}" + "\n" + dict_pprint(trigger_obj.get_trigger_constraint()),
                             color='green')
                else:
                    dot.edge(from_state.state_name(), to_state.state_name(), label=str(trigger_obj.trigger_num) + "\n" + str(trigger_obj.constraint_token) + "\n" + f"QoS: {str(trigger_obj.qos)}" + "\n" + dict_pprint(trigger_obj.get_trigger_constraint()),
                             color='red')
                # if "Object" in trigger:
                #     dot.edge(from_state.state_name(), to_state.state_name(), label=trigger, color='red')
                # else:
                #     dot.edge(from_state.state_name(), to_state.state_name(), label=trigger, color='green')

        # Save to file
        dot.render(filename, format='png', cleanup=True)

    def get_triggers_between_states(self, from_state, to_state):
        """
        获取两个节点之间的所有触发器。
        """
        trigger_list = []
        for trigger_name, to_state_obj in self.transitions[from_state].items():
            if to_state_obj is to_state:
                trigger_list.append(self.triggers[trigger_name])
        return trigger_list

    def get_triggers_to_state(self, to_state):
        """
        获取指向给定状态的所有触发器。
        """
        trigger_list = []
        for from_state, triggers in self.transitions.items():
            for trigger_name, to_state_obj in triggers.items():
                if to_state_obj is to_state:
                    trigger_list.append(self.triggers[trigger_name])
        return trigger_list

    def get_successors(self, state):
        """
        获取给定状态的所有后向节点。
        """
        successors = []
        for from_state, triggers in self.transitions.items():
            if from_state == state:
                for trigger, to_state in triggers.items():
                    successors.append(to_state)
        return successors

    def get_predecessors(self, state):
        """
        获取所有指向给定状态的节点。
        """
        predecessors = []
        for from_state, triggers in self.transitions.items():
            for trigger, to_state in triggers.items():
                if to_state == state:
                    predecessors.append(from_state)
        return predecessors

    def get_states_from_trigger(self, trigger):
        """
        获取给定触发器的前向节点和后向节点。
        """
        states = []
        for from_state, triggers in self.transitions.items():
            for trigger_name, to_state in triggers.items():
                if trigger_name == trigger.trigger_name():
                    states.append(from_state)
                    states.append(to_state)
        return states

    def get_next_trigger(self, current_state, existing_trigger_list, trigger_token=None, duplicate_flag=False):
        triggers = self.get_trigger(current_state)
        triggers_list = []
        # print("================================")
        # print(triggers)
        tmp_counter = 0
        for trigger_name, to_state in triggers.items():
            trigger_obj = self.triggers[trigger_name]
            # # 判断是不是退出边
            # if to_state.state_name() == "Phase_Exit":
            #     return trigger_obj

            # 对于不合规的边,判断是否应该被选择
            if trigger_token is None:
                # 判断是否是跨中间state的边
                if trigger_obj.constraint_token in existing_trigger_list:
                    # triggers_list.append(trigger_obj)
                    # continue
                    return trigger_obj
                # 如果是合规边，验证Qos后加入备选
                if trigger_obj.mode == "compliance":
                    # if trigger_obj.qos == self.in_phase_qos or trigger_obj.qos == "Any":
                    if trigger_obj.qos == self.in_phase_qos:
                        # print("--------------------")
                        # print(trigger_obj.name)
                        for i in range(trigger_obj.priority):
                            triggers_list.append(trigger_obj)
                    continue
                else:
                    # 发送过程SUBSCRIBE,UNSUBSCRIBE.PUBLISH PHASE下，不考虑Any的情况
                    if self.in_phase_qos == 0:
                        if trigger_obj.begin_constraint_flag and trigger_obj.qos == self.in_phase_qos:
                            for i in range(trigger_obj.priority):
                                triggers_list.append(trigger_obj)
                            continue
                    elif self.in_phase_qos == "Any":
                        # 这是AUTH Phase的情况
                        if trigger_obj.begin_constraint_flag:
                            for i in range(trigger_obj.priority):
                                triggers_list.append(trigger_obj)
                            continue
                    else:
                    # 当qos>=1时，考虑Any的情况,PUBLISH PHASE下，Any无影响
                        if trigger_obj.begin_constraint_flag and (trigger_obj.qos == self.in_phase_qos or trigger_obj.qos == "Any"):
                            for i in range(trigger_obj.priority):
                                triggers_list.append(trigger_obj)
                            continue
            else:
                if trigger_obj.constraint_token == trigger_token:
                    if duplicate_flag:
                        continue
                    else:
                        return trigger_obj
                elif trigger_obj.mode != "compliance":
                    continue
                else:
                    # if trigger_obj.qos == self.in_phase_qos or trigger_obj.qos == "Any":

                    if trigger_obj.qos == self.in_phase_qos:
                        # print("--------------------")
                        # print(trigger_obj.name)
                        for i in range(trigger_obj.priority):
                            triggers_list.append(trigger_obj)
                    continue
                    # # 发送过程SUBSCRIBE,UNSUBSCRIBE.PUBLISH PHASE下，不考虑Any的情况
                    # if self.in_phase_qos == 0:
                    #     if trigger_obj.qos == self.in_phase_qos:
                    #         for i in range(trigger_obj.priority):
                    #             triggers_list.append(trigger_obj)
                    #         continue
                    # else:
                    # # 当qos>=1时，考虑Any的情况
                    #     if (trigger_obj.qos == self.in_phase_qos) or trigger_obj.qos == "Any":
                    #         for i in range(trigger_obj.priority):
                    #             triggers_list.append(trigger_obj)
                    #         continue

            # print("==================")
            # print(triggers)

            # else:
            #     # TODO: 有可能死循环吗？
            #     # 根据Qos选择合规边
            #     if trigger_obj.qos == self.in_phase_qos or trigger_obj.qos == "Any":
            #         for i in range(trigger_obj.priority):
            #             triggers_list.append(trigger_obj)
        # pprint(triggers_list)
        # print(current_state)
        # print(self.in_phase_qos)
        if len(triggers_list) == 0:
            # 打印出异常发生时的所有关键变量
            exit(f"trigger_list is empty!\ncurrent_state:{current_state}\nin_phase_qos:{self.in_phase_qos}\nexisting_trigger_list:{existing_trigger_list}\ntrigger_token:{trigger_token}")
        return random.choice(triggers_list)

    def model_correction(self):
        # 处理有两条constraint的边
        temp_trigger_dict = self.triggers.copy()
        for trigger_name, trigger_obj in temp_trigger_dict.items():
            if isinstance(trigger_obj.constraint, list):
                # 获指向src节点的普通边
                src_state = self.get_states_from_trigger(trigger_obj)[0]
                triggers_to_src_state = self.get_triggers_to_state(src_state)
                for trigger in triggers_to_src_state:
                    if trigger.mode == "compliance":
                        new_constraint = trigger_obj.constraint[0]
                        # trigger_obj.constraint = trigger_obj.constraint[1]
                        self.triggers[trigger_name].constraint = trigger_obj.constraint[1]
                        # trigger_obj.set_name()
                        new_dist_state = src_state
                        new_src_state = self.get_states_from_trigger(trigger)[0]
                        new_trigger = self.add_transition(new_src_state, new_dist_state, qos=trigger_obj.qos, constraint=new_constraint, constraint_token=trigger_obj.constraint_token)
                        print(f"{trigger_obj.trigger_num} -> {new_trigger.trigger_num}")
                        break
                    else:
                        continue

        # 处理指向CCASP的边
        triggers_to_ccasp = self.get_triggers_to_state(self.states["Phase_CCASP"])
        for trigger_obj in triggers_to_ccasp:
            # 获取指向CCASP的边的源节点
            src_state = self.get_states_from_trigger(trigger_obj)[0]
            # print(src_state.state_name())
            triggers_to_src_state = self.get_triggers_to_state(src_state)
            # print(triggers_to_src_state)

            state_to_src_state = []
            for trigger in triggers_to_src_state:
                if trigger.mode == "compliance":
                    state_to_src_state.append(self.get_states_from_trigger(trigger)[0])
            state_to_src_state = list(set(state_to_src_state))
            # print(state_to_src_state)

            # 获取源节点的所有前向节点
            # state_to_src_state = set(self.get_predecessors(src_state))
            # if len(state_to_src_state) == 1:
            for new_src_state in state_to_src_state:
                # new_src_state = list(state_to_src_state)[0]
                new_dist_state = self.states["Phase_CCASP"]
                new_trigger = self.add_transition(new_src_state, new_dist_state, qos=trigger_obj.qos, constraint=trigger_obj.constraint, constraint_token=trigger_obj.constraint_token)
                print(f"CCASP: {trigger_obj.trigger_num} -> {new_trigger.trigger_num}")

            del self.transitions[src_state][trigger_obj.trigger_name()]


class MQTT_Auth_Phase(Basic_Phase_Model):
    def __init__(self):
        super().__init__()

        self.Init_Phase = Phase_Init()
        self.Exit_Phase = Phase_Exit()
        self.CONNECT = MQTT_CONNECT()
        self.CONNACK = MQTT_CONNACK()
        self.C_AUTH = MQTT_AUTH()
        self.S_AUTH = MQTT_AUTH(action_obj="SERVER")
        self.CCASP = Phase_CCASP()
        self.StopSending = Phase_StopSending()

        self.add_state(self.Init_Phase)
        self.add_state(self.CONNECT)
        self.add_state(self.CONNACK)
        self.add_state(self.Exit_Phase)
        self.add_state(self.S_AUTH)
        self.add_state(self.C_AUTH)
        self.add_state(self.CCASP)
        self.add_state(self.StopSending)

        self.add_transition(self.Init_Phase, self.CONNECT, qos="Any")
        self.add_transition(self.CONNECT, self.CONNACK, qos="Any")
        self.add_transition(self.CONNACK, self.Exit_Phase, qos="Any")
        # self.add_transition(self.CONNECT, self.S_AUTH, qos="Any")
        # self.add_transition(self.S_AUTH, self.C_AUTH, qos="Any")
        # self.add_transition(self.C_AUTH, self.CONNACK, qos="Any")
        self.add_transition(self.CCASP, self.Exit_Phase, qos="Any", constraint={"Object": "Server", "Action": "CCASP"})
        self.add_transition(self.StopSending, self.Exit_Phase, qos="Any", constraint={"Object": "Client", "Action": "StopSending"})

    def assign_constraint_start_state(self):
        # 将所有的mode为mutated的trigger按照trigger的constraint_token进行分组,每组存入一个列表，将所有的列表存入一个字典
        mutated_trigger_list = []
        for trigger_name, trigger_obj in self.triggers.items():
            if trigger_obj.mode == "mutated":
                mutated_trigger_list.append(trigger_obj)

        mutated_trigger_dict = {}
        for trigger_obj in mutated_trigger_list:
            if trigger_obj.constraint_token not in mutated_trigger_dict:
                mutated_trigger_dict[trigger_obj.constraint_token] = []
            mutated_trigger_dict[trigger_obj.constraint_token].append(trigger_obj)
        # debug
        # pprint(mutated_trigger_dict)

        priority_list = ["CONNECT", "C_AUTH", "S_AUTH", "CONNACK"]
        for constraint_token, trigger_list in mutated_trigger_dict.items():
            # 根据PacketName的不同，选择trigger_list中的trigger.constraint["PacketName"]最先被发送的作为起始trigger,设置trigger.begin_constraint_flag = True
            should_break = False
            for priority_packet in priority_list:
                for trigger_obj in trigger_list:
                    # if "PacketInfo" not in trigger_obj.constraint:
                    #     continue
                    if "PacketName" in trigger_obj.constraint and trigger_obj.constraint["PacketName"] == priority_packet:
                        should_break = True
                        trigger_obj.begin_constraint_flag = True
                        # print("hello")
                        # debug info
                        # pprint(f"{constraint_token}: {trigger_obj}, {trigger_obj.name}")
                        # if trigger_obj.constraint["PacketName"] == "CONNACK":
                        #     tmp = trigger_obj.constraint_token
                        #     for i in mutated_trigger_dict[tmp]:
                        #         print('-----------------')
                        #         print(i.name)
                        break
                if should_break:
                    break

    def get_packet(self, packet_name):
        if packet_name == "CONNECT":
            return self.CONNECT
        elif packet_name == "CONNACK":
            return self.CONNACK
        elif packet_name == "CCASP":
            return self.CCASP
        elif packet_name == "S_AUTH":
            return self.S_AUTH
        elif packet_name == "C_AUTH":
            return self.C_AUTH
        elif packet_name == "StopSending":
            return self.StopSending
        else:
            return -1


class MQTT_PING_Phase(Basic_Phase_Model):
    def __init__(self):
        super().__init__()

        self.Init_Phase = Phase_Init()
        self.Exit_Phase = Phase_Exit()
        self.PINGREQ = MQTT_PINGREQ()
        self.PINGRESP = MQTT_PINGRESP()
        self.CCASP = Phase_CCASP()
        self.StopSending = Phase_StopSending()

        self.add_state(self.Init_Phase)
        self.add_state(self.PINGREQ)
        self.add_state(self.PINGRESP)
        self.add_state(self.Exit_Phase)
        self.add_state(self.CCASP)
        self.add_state(self.StopSending)

        self.add_transition(self.Init_Phase, self.PINGREQ)
        self.add_transition(self.PINGREQ, self.PINGRESP)
        self.add_transition(self.PINGRESP, self.Exit_Phase)
        self.add_transition(self.CCASP, self.Exit_Phase, constraint={"Object": "Server", "Action": "CCASP"})
        self.add_transition(self.StopSending, self.Exit_Phase, constraint={"Object": "Client", "Action": "StopSending"})

    def get_packet(self, packet_name):
        if packet_name == "PINGREQ":
            return self.PINGREQ
        elif packet_name == "PINGRESP":
            return self.PINGRESP
        elif packet_name == "CCASP":
            return self.CCASP
        elif packet_name == "StopSending":
            return self.StopSending
        else:
            return -1


class MQTT_Publish_Phase(Basic_Phase_Model):
    def __init__(self) -> None:
        super().__init__()

        self.Init_Phase = Phase_Init()
        self.Exit_Phase = Phase_Exit()
        self.PUBLISH = MQTT_PUBLISH()
        self.PUBACK = MQTT_PUBACK()
        self.PUBREC = MQTT_PUBREC()
        self.PUBREL = MQTT_PUBREL()
        self.PUBCOMP = MQTT_PUBCOMP()
        self.CCASP = Phase_CCASP()
        self.StopSending = Phase_StopSending()

        self.add_state(self.Init_Phase)
        self.add_state(self.CCASP)
        self.add_state(self.StopSending)
        self.add_state(self.PUBLISH)
        self.add_state(self.Exit_Phase)
        self.add_transition(self.Init_Phase, self.PUBLISH, qos=0)
        self.add_transition(self.PUBLISH, self.Exit_Phase, qos=0)
        self.add_state(self.PUBACK)

        self.add_transition(self.Init_Phase, self.PUBLISH, qos=1)
        self.add_transition(self.PUBLISH, self.PUBACK, qos=1)
        self.add_transition(self.PUBACK, self.Exit_Phase, qos=1)

        self.add_state(self.PUBREC)
        self.add_state(self.PUBREL)
        self.add_state(self.PUBCOMP)

        self.add_transition(self.Init_Phase, self.PUBLISH, qos=2)
        self.add_transition(self.PUBLISH, self.PUBREC, qos=2)
        self.add_transition(self.PUBREC, self.PUBREL, qos=2)
        self.add_transition(self.PUBREL, self.PUBCOMP, qos=2)
        self.add_transition(self.PUBCOMP, self.Exit_Phase, qos=2)
        self.add_transition(self.CCASP, self.Exit_Phase, constraint={"Object": "Server", "Action": "CCASP"})
        self.add_transition(self.StopSending, self.Exit_Phase, constraint={"Object": "Client", "Action": "StopSending"})

    def assign_constraint_start_state(self):
        # 将所有的mode为mutated的trigger按照trigger的constraint_token进行分组,每组存入一个列表，将所有的列表存入一个字典
        mutated_trigger_list = []
        for trigger_name, trigger_obj in self.triggers.items():
            if trigger_obj.mode == "mutated":
                mutated_trigger_list.append(trigger_obj)

        mutated_trigger_dict = {}
        for trigger_obj in mutated_trigger_list:
            if trigger_obj.constraint_token not in mutated_trigger_dict:
                mutated_trigger_dict[trigger_obj.constraint_token] = []
            mutated_trigger_dict[trigger_obj.constraint_token].append(trigger_obj)
        # debug
        # pprint(mutated_trigger_dict)

        priority_list = ["PUBLISH", "PUBACK", "PUBREC", "PUBREL", "PUBCOMP"]
        for constraint_token, trigger_list in mutated_trigger_dict.items():
            # 根据PacketName的不同，选择trigger_list中的trigger.constraint["PacketName"]最先被发送的作为起始trigger,设置trigger.begin_constraint_flag = True
            should_break = False
            for priority_packet in priority_list:
                for trigger_obj in trigger_list:
                    # if "PacketInfo" not in trigger_obj.constraint:
                    #     continue
                    if "PacketName" in trigger_obj.constraint and trigger_obj.constraint["PacketName"] == priority_packet:
                        should_break = True
                        trigger_obj.begin_constraint_flag = True
                        # print("hello")
                        # debug info
                        # pprint(f"{constraint_token}: {trigger_obj}, {trigger_obj.name}")
                        # if trigger_obj.constraint["PacketName"] == "PUBCOMP":
                        #     tmp = trigger_obj.constraint_token
                        #     for i in mutated_trigger_dict[tmp]:
                        #         print('-----------------')
                        #         print(i.name)
                        break
                if should_break:
                    break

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
        elif packet_name == "StopSending":
            return self.StopSending
        else:
            return -1


class MQTT_Subscribe_Phase(Basic_Phase_Model):
    def __init__(self):
        super().__init__()

        self.Init_Phase = Phase_Init()
        self.Exit_Phase = Phase_Exit()
        self.SUBSCRIBE = MQTT_SUBSCRIBE()
        self.SUBACK = MQTT_SUBACK()
        self.CCASP = Phase_CCASP()
        self.StopSending = Phase_StopSending()

        self.add_state(self.Init_Phase)
        self.add_state(self.SUBSCRIBE)
        self.add_state(self.SUBACK)
        self.add_state(self.Exit_Phase)
        self.add_state(self.CCASP)
        self.add_state(self.StopSending)

        self.add_transition(self.Init_Phase, self.SUBSCRIBE, qos=0)
        self.add_transition(self.SUBSCRIBE, self.Exit_Phase, qos=0)

        self.add_transition(self.Init_Phase, self.SUBSCRIBE, qos=1)
        self.add_transition(self.SUBSCRIBE, self.SUBACK, qos=1)
        self.add_transition(self.SUBACK, self.Exit_Phase, qos=1)

        self.add_transition(self.Init_Phase, self.SUBSCRIBE, qos=2)
        self.add_transition(self.SUBSCRIBE, self.SUBACK, qos=2)
        self.add_transition(self.SUBACK, self.Exit_Phase, qos=2)
        self.add_transition(self.CCASP, self.Exit_Phase, constraint={"Object": "Server", "Action": "CCASP"})
        self.add_transition(self.StopSending, self.Exit_Phase, constraint={"Object": "Client", "Action": "StopSending"})

    def assign_constraint_start_state(self):
        mutated_trigger_list = []
        for trigger_name, trigger_obj in self.triggers.items():
            if trigger_obj.mode == "mutated":
                mutated_trigger_list.append(trigger_obj)

        mutated_trigger_dict = {}
        for trigger_obj in mutated_trigger_list:
            if trigger_obj.constraint_token not in mutated_trigger_dict:
                mutated_trigger_dict[trigger_obj.constraint_token] = []
            mutated_trigger_dict[trigger_obj.constraint_token].append(trigger_obj)
        # debug
        # pprint(mutated_trigger_dict)

        priority_list = ["SUBSCRIBE", "SUBACK"]
        for constraint_token, trigger_list in mutated_trigger_dict.items():
            # 根据PacketName的不同，选择trigger_list中的trigger.constraint["PacketName"]最先被发送的作为起始trigger,设置trigger.begin_constraint_flag = True
            should_break = False
            for priority_packet in priority_list:
                for trigger_obj in trigger_list:
                    # if "PacketInfo" not in trigger_obj.constraint:
                    #     continue
                    if "PacketName" in trigger_obj.constraint and trigger_obj.constraint["PacketName"] == priority_packet:
                        should_break = True
                        trigger_obj.begin_constraint_flag = True
                        # print("hello")
                        # debug info
                        # pprint(f"{constraint_token}: {trigger_obj}, {trigger_obj.name}")
                        # if trigger_obj.constraint["PacketName"] == "PUBCOMP":
                        #     tmp = trigger_obj.constraint_token
                        #     for i in mutated_trigger_dict[tmp]:
                        #         print('-----------------')
                        #         print(i.name)
                        break
                if should_break:
                    break

    def get_packet(self, packet_name):
        if packet_name == "SUBSCRIBE":
            return self.SUBSCRIBE
        elif packet_name == "SUBACK":
            return self.SUBACK
        elif packet_name == "CCASP":
            return self.CCASP
        elif packet_name == "StopSending":
            return self.StopSending
        else:
            return -1


class MQTT_Unsubscribe_Phase(Basic_Phase_Model):
    def __init__(self):
        super().__init__()

        self.Init_Phase = Phase_Init()
        self.Exit_Phase = Phase_Exit()
        self.UNSUBSCRIBE = MQTT_UNSUBSCRIBE()
        self.UNSUBACK = MQTT_UNSUBACK()
        self.CCASP = Phase_CCASP()
        self.StopSending = Phase_StopSending()

        self.add_state(self.Init_Phase)
        self.add_state(self.UNSUBSCRIBE)
        self.add_state(self.UNSUBACK)
        self.add_state(self.Exit_Phase)
        self.add_state(self.CCASP)
        self.add_state(self.StopSending)

        self.add_transition(self.Init_Phase, self.UNSUBSCRIBE, qos=0)
        # self.add_transition(self.UNSUBSCRIBE, self.UNSUBACK, qos=0)
        self.add_transition(self.UNSUBSCRIBE, self.Exit_Phase, qos=0)

        self.add_transition(self.Init_Phase, self.UNSUBSCRIBE, qos=1)
        self.add_transition(self.UNSUBSCRIBE, self.UNSUBACK, qos=1)
        self.add_transition(self.UNSUBACK, self.Exit_Phase, qos=1)

        self.add_transition(self.Init_Phase, self.UNSUBSCRIBE, qos=2)
        self.add_transition(self.UNSUBSCRIBE, self.UNSUBACK, qos=2)
        self.add_transition(self.UNSUBACK, self.Exit_Phase, qos=2)
        self.add_transition(self.CCASP, self.Exit_Phase, qos="Any", constraint={"Object": "Server", "Action": "CCASP"})
        self.add_transition(self.StopSending, self.Exit_Phase, qos="Any", constraint={"Object": "Client", "Action": "StopSending"})

    def assign_constraint_start_state(self):
        mutated_trigger_list = []
        for trigger_name, trigger_obj in self.triggers.items():
            if trigger_obj.mode == "mutated":
                mutated_trigger_list.append(trigger_obj)

        mutated_trigger_dict = {}
        for trigger_obj in mutated_trigger_list:
            if trigger_obj.constraint_token not in mutated_trigger_dict:
                mutated_trigger_dict[trigger_obj.constraint_token] = []
            mutated_trigger_dict[trigger_obj.constraint_token].append(trigger_obj)
        # debug
        # pprint(mutated_trigger_dict)

        priority_list = ["UNSUBSCRIBE", "UNSUBACK"]
        for constraint_token, trigger_list in mutated_trigger_dict.items():
            # 根据PacketName的不同，选择trigger_list中的trigger.constraint["PacketName"]最先被发送的作为起始trigger,设置trigger.begin_constraint_flag = True
            should_break = False
            for priority_packet in priority_list:
                for trigger_obj in trigger_list:
                    # if "PacketInfo" not in trigger_obj.constraint:
                    #     continue
                    if "PacketName" in trigger_obj.constraint and trigger_obj.constraint["PacketName"] == priority_packet:
                        should_break = True
                        trigger_obj.begin_constraint_flag = True
                        # print("hello")
                        # debug info
                        # pprint(f"{constraint_token}: {trigger_obj}, {trigger_obj.name}")
                        # if trigger_obj.constraint["PacketName"] == "PUBCOMP":
                        #     tmp = trigger_obj.constraint_token
                        #     for i in mutated_trigger_dict[tmp]:
                        #         print('-----------------')
                        #         print(i.name)
                        break
                if should_break:
                    break

    def get_packet(self, packet_name):
        if packet_name == "UNSUBSCRIBE":
            return self.UNSUBSCRIBE
        elif packet_name == "UNSUBACK":
            return self.UNSUBACK
        elif packet_name == "CCASP":
            return self.CCASP
        elif packet_name == "StopSending":
            return self.StopSending
        else:
            return -1


class MQTT_Disconnect_Phase(Basic_Phase_Model):
    def __init__(self):
        super().__init__()
        self.Init_Phase = Phase_Init()
        self.Exit_Phase = Phase_Exit()
        self.DISCONNECT = MQTT_DISCONNECT()
        self.CCASP = Phase_CCASP()
        self.StopSending = Phase_StopSending()

        self.add_state(self.Init_Phase)
        self.add_state(self.DISCONNECT)
        self.add_state(self.CCASP)
        self.add_state(self.Exit_Phase)
        self.add_state(self.StopSending)

        self.add_transition(self.Init_Phase, self.DISCONNECT, qos="Any")
        self.add_transition(self.DISCONNECT, self.Exit_Phase, qos="Any")
        self.add_transition(self.CCASP, self.Exit_Phase, qos="Any", constraint={"Object": "Server", "Action": "CCASP"})
        self.add_transition(self.StopSending, self.Exit_Phase, qos="Any", constraint={"Object": "Client", "Action": "StopSending"})

    def assign_constraint_start_state(self):
        mutated_trigger_list = []
        for trigger_name, trigger_obj in self.triggers.items():
            if trigger_obj.mode == "mutated":
                mutated_trigger_list.append(trigger_obj)

        mutated_trigger_dict = {}
        for trigger_obj in mutated_trigger_list:
            if trigger_obj.constraint_token not in mutated_trigger_dict:
                mutated_trigger_dict[trigger_obj.constraint_token] = []
            mutated_trigger_dict[trigger_obj.constraint_token].append(trigger_obj)
        # debug
        # pprint(mutated_trigger_dict)

        priority_list = ["DISCONNECT"]
        for constraint_token, trigger_list in mutated_trigger_dict.items():
            # 根据PacketName的不同，选择trigger_list中的trigger.constraint["PacketName"]最先被发送的作为起始trigger,设置trigger.begin_constraint_flag = True
            should_break = False
            for priority_packet in priority_list:
                for trigger_obj in trigger_list:
                    # if "PacketInfo" not in trigger_obj.constraint:
                    #     continue
                    if "PacketName" in trigger_obj.constraint and trigger_obj.constraint["PacketName"] == priority_packet:
                        should_break = True
                        trigger_obj.begin_constraint_flag = True
                        # print("hello")
                        # debug info
                        # pprint(f"{constraint_token}: {trigger_obj}, {trigger_obj.name}")
                        # if trigger_obj.constraint["PacketName"] == "PUBCOMP":
                        #     tmp = trigger_obj.constraint_token
                        #     for i in mutated_trigger_dict[tmp]:
                        #         print('-----------------')
                        #         print(i.name)
                        break
                if should_break:
                    break

    def get_packet(self, packet_name):
        if packet_name == "DISCONNECT":
            return self.DISCONNECT
        elif packet_name == "CCASP":
            return self.CCASP
        elif packet_name == "StopSending":
            return self.StopSending
        else:
            return -1


class Any_Phase(Basic_Phase_Model):
    def __init__(self):
        super().__init__()
        self.Init_Phase = Phase_Init()
        self.Exit_Phase = Phase_Exit()
        self.CCASP = Phase_CCASP()
        self.StopSending = Phase_StopSending()

        self.add_state(self.Init_Phase)
        self.add_state(self.Exit_Phase)
        self.add_state(self.CCASP)
        self.add_state(self.StopSending)

        self.add_transition(self.Init_Phase, self.Exit_Phase)

    def get_packet(self, packet_name):
        if packet_name == "CCASP":
            return self.CCASP
        else:
            return -1


class MQTT_Interprocedual(Basic_Phase_Model):
    def __init__(self):
        super().__init__()

        self.Init_Phase = Phase_Init()
        self.Exit_Phase = Phase_Exit()
        # self.Any = Any_Packet()

        self.Auth_Phase = MQTT_PACKETS_PHASE(MQTT_Auth_Phase())
        self.Publish_Phase = MQTT_PACKETS_PHASE(MQTT_Publish_Phase())
        self.Subscribe_Phase = MQTT_PACKETS_PHASE(MQTT_Subscribe_Phase())
        self.Unsubscribe_Phase = MQTT_PACKETS_PHASE(MQTT_Unsubscribe_Phase())
        self.Disconnect_Phase = MQTT_PACKETS_PHASE(MQTT_Disconnect_Phase())
        self.Ping_Phase = MQTT_PACKETS_PHASE(MQTT_PING_Phase())
        self.Any_Phase = MQTT_PACKETS_PHASE(Any_Packet())

        self.add_state(self.Init_Phase)
        self.add_state(self.Exit_Phase)
        self.add_state(self.Auth_Phase)
        self.add_state(self.Publish_Phase)
        self.add_state(self.Subscribe_Phase)
        self.add_state(self.Unsubscribe_Phase)
        self.add_state(self.Disconnect_Phase)
        self.add_state(self.Ping_Phase)
        self.add_state(self.Any_Phase)

        # self.add_transition(self.Init_Phase, self.Publish_Phase)
        self.add_transition(self.Init_Phase, self.Auth_Phase)
        # self.add_transition(self.Init_Phase, self.Subscribe_Phase)
        # self.add_transition(self.Init_Phase, self.Unsubscribe_Phase)
        self.add_transition(self.Auth_Phase, self.Publish_Phase)
        self.add_transition(self.Auth_Phase, self.Subscribe_Phase)
        self.add_transition(self.Auth_Phase, self.Unsubscribe_Phase)
        self.add_transition(self.Publish_Phase, self.Unsubscribe_Phase)
        self.add_transition(self.Subscribe_Phase, self.Unsubscribe_Phase)
        self.add_transition(self.Subscribe_Phase, self.Publish_Phase)
        self.add_transition(self.Publish_Phase, self.Subscribe_Phase)
        self.add_transition(self.Unsubscribe_Phase, self.Publish_Phase)
        self.add_transition(self.Unsubscribe_Phase, self.Subscribe_Phase)
        self.add_transition(self.Publish_Phase, self.Disconnect_Phase)
        self.add_transition(self.Subscribe_Phase, self.Disconnect_Phase)
        self.add_transition(self.Unsubscribe_Phase, self.Disconnect_Phase)
        self.add_transition(self.Disconnect_Phase, self.Exit_Phase)
        # self.add_transition(self.Init_Phase, self.Any_Phase)
        self.add_transition(self.Any_Phase, self.Exit_Phase)

    def add_transition(self, from_state, to_state, qos=None, constraint=None, constraint_token=None):
        if (type(from_state).__name__ == "MQTT_PACKETS_PHASE" and type(to_state).__name__ == "MQTT_PACKETS_PHASE") or \
                type(from_state).__name__ == "Phase_Init" or \
                type(to_state).__name__ == "Phase_Exit":
        # if target_pkt is None:
        # 创建Phase_to_Phase的基本转换
            Phase_Triger.trigger_num += 1
            triger_obj = Phase_Triger(name="phase_to_phase")

            if from_state not in self.transitions:
                self.transitions[from_state] = {}
            self.transitions[from_state][triger_obj.trigger_name()] = to_state

            self.triggers[triger_obj.trigger_name()] = triger_obj
        else:
            phase_mapping = {
                "Connect": self.Auth_Phase,
                "Publish": self.Publish_Phase,
                "Subscribe": self.Subscribe_Phase,
                "Unsubscribe": self.Unsubscribe_Phase,
                "Disconnect": self.Disconnect_Phase,
                "Ping": self.Ping_Phase
            }
            from_state_phase_key = get_mqtt_phase(type(from_state).__name__)
            to_state_phase_key = get_mqtt_phase(type(to_state).__name__)

            # if from_state == "Any" or to_state == "Any":
            #     phase_list = [self.Auth_Phase.get_phase(), self.Publish_Phase.get_phase(), self.Subscribe_Phase.get_phase(),
            #      self.Unsubscribe_Phase.get_phase(), self.Disconnect_Phase.get_phase(), self.Ping_Phase.get_phase()]
            #     for current_phase in phase_list:
            #         current_phase.add_transition(current_phase.get_packet(from_state), to_state, qos=qos, constraint=constraint)

            if from_state_phase_key == to_state_phase_key != "Unknown" or type(to_state).__name__ == "Phase_CCASP" or type(to_state).__name__ == "Phase_StopSending":
                current_phase = phase_mapping.get(from_state_phase_key, None)
                if current_phase is None:
                    print(from_state_phase_key)   # debug info
                    exit("1111111111111")
                current_phase.packet_phase_obj.add_transition(from_state, to_state, qos=qos, constraint=constraint, constraint_token=constraint_token)

            else:
                # 在过程间交互图上增加边
                if from_state == "Any":
                    from_state_phase = self.Any_Phase.get_phase()
                else:
                    from_state_phase = phase_mapping.get(from_state_phase_key, None)
                # from_state_phase = phase_mapping.get(from_state_phase_key, None)
                to_state_phase = phase_mapping.get(to_state_phase_key, None)
                if from_state_phase is None or to_state_phase is None:
                    print(type(from_state_phase).__name__)
                    print(type(to_state_phase).__name__)
                    exit("2222222222")
                src_pkt_constraint = constraint[0]
                dist_pkt_constraint = constraint[1]

                Phase_Triger.trigger_num += 1

                # triger_obj = Phase_Triger(name="phase_to_packet", source_packet_constraint=src_pkt_constraint, dist_packet_constraint=dist_pkt_constraint)
                #
                # if from_state_phase not in self.transitions:
                #     self.transitions[from_state_phase] = {}
                # self.transitions[from_state_phase][triger_obj.trigger_name()] = to_state_phase
                #
                # self.triggers[triger_obj.trigger_name()] = triger_obj

    def constraint_key_to_packet_obj(self, from_state_key_string, to_state_key_string = None):

        MQTT_Packet = {
            "CONNECT": self.Auth_Phase.get_phase(),
            "CONNACK": self.Auth_Phase.get_phase(),
            "S_AUTH": self.Auth_Phase.get_phase(),
            "C_AUTH": self.Auth_Phase.get_phase(),
            "PUBLISH": self.Publish_Phase.get_phase(),
            "PUBACK": self.Publish_Phase.get_phase(),
            "PUBREC": self.Publish_Phase.get_phase(),
            "PUBREL": self.Publish_Phase.get_phase(),
            "PUBCOMP": self.Publish_Phase.get_phase(),
            "SUBSCRIBE": self.Subscribe_Phase.get_phase(),
            "SUBACK": self.Subscribe_Phase.get_phase(),
            "UNSUBSCRIBE": self.Unsubscribe_Phase.get_phase(),
            "UNSUBACK": self.Unsubscribe_Phase.get_phase(),
            "PINGREQ": self.Ping_Phase.get_phase(),
            "PINGRESP": self.Ping_Phase.get_phase(),
            "DISCONNECT": self.Disconnect_Phase.get_phase(),
            "ALL": self.Any_Phase.get_phase()
        }

        if to_state_key_string is None:
            from_state_packet = MQTT_Packet[from_state_key_string].get_packet(from_state_key_string)
            return from_state_packet

        from_state_packet = MQTT_Packet[from_state_key_string].get_packet(from_state_key_string)
        if to_state_key_string == "CCASP":
            to_state_packet = MQTT_Packet[from_state_key_string].get_packet("CCASP")
        elif to_state_key_string == "StopSending":
            to_state_packet = MQTT_Packet[from_state_key_string].get_packet("StopSending")
        else:
            to_state_packet = MQTT_Packet[to_state_key_string].get_packet(to_state_key_string)
        return [from_state_packet, to_state_packet]

    def extract_constraint(self, spec):
        constraint = {}
        constraint.update({"Object": spec["Object"]})
        constraint.update(spec["PacketInfo"])
        constraint.update({"Action": spec["Action"]})
        return constraint

    def handle_auth_packet(self, packet):
        if packet["PacketInfo"]["PacketName"] == "AUTH":
            if packet["Object"] == "Server":
                packet["PacketInfo"]["PacketName"] = "S_AUTH"
            else:
                packet["PacketInfo"]["PacketName"] = "C_AUTH"

    def trigger_parser(self, spec):
        constraint_token = generate_token()
        for index in range(len(spec["Sequence"]) - 1):
            if spec["Sequence"][index]["PacketInfo"]["PacketName"] == "ALL" and spec["Sequence"][index]["Action"] == "SendingPacket":
                # 这里硬编码了
                to_state = spec["Sequence"][index + 1]["PacketInfo"]["PacketName"]
                qos = spec["Sequence"][index]["Qos"]

                constraint = []
                constraint.append(self.extract_constraint(spec["Sequence"][index]))
                constraint.append(self.extract_constraint(spec["Sequence"][index + 1]))
                to_state = self.constraint_key_to_packet_obj(to_state)

                self.add_transition("Any", to_state, qos=qos, constraint=constraint)
            elif spec["Sequence"][index]["Action"] == "SendingPacket" and spec["Sequence"][index + 1]["Action"] == "SendingPacket":

                if spec["Sequence"][index]["PacketInfo"]["PacketName"] == "AUTH" or \
                        spec["Sequence"][index + 1]["PacketInfo"]["PacketName"] == "AUTH":
                    # 单独处理AUTH数据包的问题(这里写的真的好蠢......)
                    self.handle_auth_packet(spec["Sequence"][index])
                    self.handle_auth_packet(spec["Sequence"][index + 1])

                from_state = spec["Sequence"][index]["PacketInfo"]["PacketName"]
                to_state = spec["Sequence"][index + 1]["PacketInfo"]["PacketName"]
                qos = spec["Sequence"][index]["Qos"]

                if spec["Sequence"][index]["PacketInfo"]["PacketName"] == spec["Sequence"][index+1]["PacketInfo"]["PacketName"]:
                    constraint = self.extract_constraint(spec["Sequence"][index])
                else:
                    constraint = []
                    constraint.append(self.extract_constraint(spec["Sequence"][index]))
                    constraint.append(self.extract_constraint(spec["Sequence"][index+1]))

                state_list = self.constraint_key_to_packet_obj(from_state, to_state)
                self.add_transition(state_list[0], state_list[1], qos=qos, constraint=constraint, constraint_token=constraint_token)

            elif spec["Sequence"][index]["Action"] == "SendingPacket" and spec["Sequence"][index + 1]["Action"] == "StopSending":
                from_state = spec["Sequence"][index]["PacketInfo"]["PacketName"]
                to_state = "StopSending"
                qos = spec["Sequence"][index]["Qos"]

                constraint = self.extract_constraint(spec["Sequence"][index])
                state_list = self.constraint_key_to_packet_obj(from_state, to_state)

                self.add_transition(state_list[0], state_list[1], qos=qos, constraint=constraint, constraint_token=constraint_token)

            elif spec["Sequence"][index]["Action"] == "SendingPacket" and spec["Sequence"][index+1]["Action"] == "CCASP":

                if spec["Sequence"][index]["PacketInfo"]["PacketName"] == "AUTH":
                    # 单独处理AUTH数据包的问题(这里写的真的好蠢......)
                    self.handle_auth_packet(spec["Sequence"][index])

                from_state = spec["Sequence"][index]["PacketInfo"]["PacketName"]
                to_state = "CCASP"
                qos = spec["Sequence"][index]["Qos"]

                constraint = self.extract_constraint(spec["Sequence"][index])
                state_list = self.constraint_key_to_packet_obj(from_state, to_state)

                self.add_transition(state_list[0], state_list[1], qos=qos, constraint=constraint, constraint_token=constraint_token)

            elif spec["Sequence"][index]["Action"] == "SendingPacket" and spec["Sequence"][index + 1]["Action"] == "NewProcess":
                from_state = spec["Sequence"][index]["PacketInfo"]["PacketName"]
                to_state = spec["Sequence"][index + 1]["PacketInfo"]["PacketName"]
                qos = spec["Sequence"][index]["Qos"]

                constraint = []
                constraint.append(self.extract_constraint(spec["Sequence"][index]))
                constraint.append(self.extract_constraint(spec["Sequence"][index+1]))

                state_list = self.constraint_key_to_packet_obj(from_state, to_state)

                self.add_transition(state_list[0], state_list[1], qos=qos, constraint=constraint, constraint_token=constraint_token)

    def get_next_trigger(self, current_state, trigger_token=None):
        triggers = self.get_trigger(current_state)
        triggers_list = []
        for trigger_name, to_state in triggers.items():
            trigger_obj = self.triggers[trigger_name]
            if trigger_token is not None and trigger_obj.constraint_token == trigger_token:
                return trigger_obj
            for i in range(trigger_obj.priority):
                triggers_list.append(trigger_obj)
        return random.choice(triggers_list)

    def generate_mqtt_in_phase_interaction(self, phase_state_obj, init_constraint=None, exit_constraint=None):
        """
        在Phase内部遍历模型，返回Phase内的trigger列表。
        """
        in_phase_constraint_token = set()  # PUBLISH Phase中存在跨节点的约束
        in_phase_mqtt_messages = []
        in_phase_state = phase_state_obj.get_phase()
        # 获取类名
        if in_phase_state.__class__.__name__ in ["MQTT_Auth_Phase", "MQTT_Disconnect_Phase"]:
            in_phase_state.in_phase_qos = "Any"
        else:
            in_phase_state.in_phase_qos = random.choice([0, 1, 2])

        if init_constraint is None:
            # 从Init开始
            in_phase_state.set_state("Phase_Init")
        else:
            # TODO: 修正constraint -> Phase_Name
            in_phase_state.set_state(init_constraint)
            in_phase_mqtt_messages.append(init_constraint)
        tmp_flag = False


        tmp_trigger_list = []

        trigger = in_phase_state.get_next_trigger(in_phase_state.current_state, in_phase_constraint_token)
        in_phase_state.trigger(trigger)
        # in_phase_mqtt_messages.append(trigger)

        if exit_constraint is None:
            if trigger.constraint_token is not None:
                in_phase_constraint_token.add(trigger.constraint_token)
            # while in_phase_state.current_state is not in_phase_state.states["Phase_Exit"] and \
            #         in_phase_state.current_state is not in_phase_state.states["Phase_CCASP"]:
            while in_phase_state.current_state is not in_phase_state.states["Phase_Exit"]:
                # 判断是否为图上的环
                if len(tmp_trigger_list) > 2:
                    tmp_flag = True
                elif trigger in tmp_trigger_list:
                    tmp_trigger_list.append(trigger)
                elif trigger not in tmp_trigger_list:
                    tmp_trigger_list = []
                    tmp_trigger_list.append(trigger)

                in_phase_mqtt_messages.append(trigger)

                # if trigger.begin_constraint_flag:
                #     trigger = in_phase_state.get_next_trigger(in_phase_state.current_state, trigger_token=trigger.constraint_token)
                # else:
                #     trigger = in_phase_state.get_next_trigger(in_phase_state.current_state)
                if tmp_flag:
                    trigger = in_phase_state.get_next_trigger(in_phase_state.current_state, in_phase_constraint_token,
                                                              trigger_token=trigger.constraint_token, duplicate_flag=tmp_flag)
                    tmp_flag = False
                else:
                    trigger = in_phase_state.get_next_trigger(in_phase_state.current_state, in_phase_constraint_token,
                                                              trigger_token=trigger.constraint_token)





                in_phase_state.trigger(trigger)

            return {in_phase_state.in_phase_qos: in_phase_mqtt_messages}
        else:
            exit("Exint from DFS!!!!!!!!!!")
            in_phase_exit_state = in_phase_state.states[exit_constraint]
            # 存储所有路径
            paths = []
            # 存储当前路径
            path = []

            def dfs(current_state):
                # 如果当前状态是结束状态，则将当前路径添加到路径列表中
                if current_state == in_phase_exit_state:
                    # 复制路径并添加到路径列表中
                    paths.append(list(path))
                    return

                # 遍历当前状态的所有后继状态
                for trigger_name, next_state in self.transitions[current_state].items():
                    # 获取触发器对象
                    trigger_obj = self.triggers[trigger_name]
                    # 检查触发器的mode属性是否为"compliance"
                    if trigger_obj.mode == "compliance":
                        # 将触发器添加到路径中
                        path.append(trigger_obj)
                        # 递归调用DFS
                        dfs(next_state)
                        # 回溯，移除触发器
                        path.pop()

            # 从开始状态开始DFS
            print("---------start dfs----------")
            dfs(in_phase_state.current_state)

            print(paths)
            select_path = random.choice(paths)
            print(select_path)

            # for trigger in select_path:
            #     in_phase_state.trigger(trigger)
            #     in_phase_mqtt_messages.append(trigger.constraint)

            return in_phase_mqtt_messages.append(select_path)

    def generate_mqtt_sequence(self):
        """
        返回一个列表，列表中的每个元素都是一个字典，字典中包含了一个交互信息。
        {
            “Object”: "",
            "Parameters": {
                xxxx
            }
        }
        """
        self.set_state("Phase_Init")
        mqtt_messages = []

        trigger = self.get_next_trigger(self.current_state)
        # 触发转换
        self.trigger(trigger)
        # mqtt_messages.append(self.generate_mqtt_in_phase_interaction(self.current_state))

        # 遍历模型，直到curent_state为Exit_Phase
        while self.current_state != self.states["Phase_Exit"]:
            if trigger.mode == "phase_to_phase":
                mqtt_messages.append(self.generate_mqtt_in_phase_interaction(self.current_state))
            else:
                mqtt_messages[-1] = self.generate_mqtt_in_phase_interaction(self.current_state, exit_constraint=trigger.source_packet_constraint)
                mqtt_messages.append(self.generate_mqtt_in_phase_interaction(self.current_state, init_constraint=trigger.dist_packet_constraint))

            # 选择一个触发器
            trigger = self.get_next_trigger(self.current_state)
            # print(trigger.trigger_name())
            # 触发转换
            self.trigger(trigger)

        return mqtt_messages

    def build_interprocedual_model(self, specification_json_path="../sequence_constraint.json"):
        specifications = load_sequence_constraint(specification_json_path)
        for spec_item in specifications:
            self.trigger_parser(spec_item)

        # self.Publish_Phase.get_phase().generate_dot_file("../imgs/Publish_phase_img")

        # correct model
        self.Auth_Phase.get_phase().model_correction()
        self.Auth_Phase.get_phase().assign_constraint_start_state()
        self.Publish_Phase.get_phase().model_correction()
        self.Publish_Phase.get_phase().assign_constraint_start_state()
        self.Ping_Phase.get_phase().model_correction()

        self.Subscribe_Phase.get_phase().model_correction()
        self.Subscribe_Phase.get_phase().assign_constraint_start_state()
        self.Unsubscribe_Phase.get_phase().model_correction()
        self.Unsubscribe_Phase.get_phase().assign_constraint_start_state()
        self.Disconnect_Phase.get_phase().model_correction()
        self.Disconnect_Phase.get_phase().assign_constraint_start_state()

    def generate_dot_file(self, filename='state_machine'):
        dot = graphviz.Digraph(comment='State Machine')

        # Add states
        for state_name, state in self.states.items():
            dot.node(state_name, label=state_name, color='yellow', style='filled')

        # Add transitions
        for from_state, triggers in self.transitions.items():
            for trigger, to_state in triggers.items():
                trigger_obj = self.triggers[trigger]
                # try:
                #     if trigger_obj.constraint == "compliance":
                #         dot.edge(from_state.state_name(), to_state.state_name(), label=trigger_obj.constraint, color='green')
                #     else:
                #         dot.edge(from_state.state_name(), to_state.state_name(), label=trigger_obj.constraint, color='red')
                # except:
                #     print(from_state)
                #     print(to_state)
                #     print(trigger)
                #     print(trigger_obj.constraint)
                #     exit(1)
                # label = str(trigger_obj.trigger_num) + "\n" + dict_pprint(trigger_obj.constraints)
                if trigger_obj.mode == "phase_to_phase":
                    dot.edge(from_state.state_name(), to_state.state_name(), label=trigger_obj.trigger_name(),
                             color='green')
                else:
                    dot.edge(from_state.state_name(), to_state.state_name(), label=trigger_obj.trigger_name(),
                             color='red')
                # if "Object" in trigger:
                #     dot.edge(from_state.state_name(), to_state.state_name(), label=trigger, color='red')
                # else:
                #     dot.edge(from_state.state_name(), to_state.state_name(), label=trigger, color='green')

        # Save to file
        dot.render(filename, format='png', cleanup=True)

    def generate_phase_image(self):
        self.Auth_Phase.get_phase().generate_dot_file("../imgs/Auth_phase_img_corrected")
        self.Publish_Phase.get_phase().generate_dot_file("../imgs/Publish_phase_img_corrected")
        self.Ping_Phase.get_phase().generate_dot_file("../imgs/Ping_phase_img_corrected")
        self.Subscribe_Phase.get_phase().generate_dot_file("../imgs/Subscribe_phase_img_corrected")
        self.Unsubscribe_Phase.get_phase().generate_dot_file("../imgs/Unsubscribe_phase_img_corrected")
        self.Disconnect_Phase.get_phase().generate_dot_file("../imgs/Disconnect_phase_img_corrected")
        self.generate_dot_file("../imgs/Interprocedual_Model")



def load_sequence_constraint(constraint_path='./sequence_constraint.json'):
    with open(constraint_path) as f:
        constraint = json.load(f)
    return constraint


if __name__ == "__main__":

    phase_dict ={
        "Connect": MQTT_Auth_Phase(),
        "Publish": MQTT_Publish_Phase(),
        "Subscribe": MQTT_Subscribe_Phase(),
        "Unsubscribe": MQTT_Unsubscribe_Phase(),
        "Disconnect": MQTT_Auth_Phase(),
        "Ping": MQTT_PING_Phase()
    }

    m = MQTT_Interprocedual()
    specs = load_sequence_constraint('../sequence_constraint.json')
    for spec in specs:
        print(spec["RAW"])
        # if spec["RAW"] == "The Server MUST process a second CONNECT packet sent from a Client as a Protocol Error and close the Network Connection.":
        m.trigger_parser(spec)
    # for statename, state in m.Publish_Phase.get_phase().states.items():
    #     print(statename)
    #     print(m.Publish_Phase.get_phase().get_predecessors(state))
    # m.generate_dot_file("../imgs/phase_test_image")
    # m.Auth_Phase.get_phase().generate_dot_file("../imgs/Auth_phase_img")
    # m.Publish_Phase.get_phase().generate_dot_file("../imgs/Publish_phase_img")
    # m.Ping_Phase.get_phase().generate_dot_file("../imgs/Ping_phase_img")
    # m.Subscribe_Phase.get_phase().generate_dot_file("../imgs/Subscribe_phase_img")
    # m.Unsubscribe_Phase.get_phase().generate_dot_file("../imgs/Unsubscribe_phase_img")
    # m.Disconnect_Phase.get_phase().generate_dot_file("../imgs/Disconnect_phase_img")

    print("Auth_Phase")
    m.Auth_Phase.get_phase().model_correction()
    # m.Auth_Phase.get_phase().generate_dot_file("../imgs/Auth_phase_img_corrected")
    # m.Auth_Phase.get_phase().assign_constraint_start_state()
    m.Auth_Phase.get_phase().print_model_information()
    print("-------------------")
    print("Publish_Phase")
    m.Publish_Phase.get_phase().model_correction()
    m.Publish_Phase.get_phase().generate_dot_file("../imgs/Publish_phase_img_corrected")
    m.Publish_Phase.get_phase().print_model_information()
    print("-------------------")
    print("Ping_Phase")
    m.Ping_Phase.get_phase().model_correction()
    m.Ping_Phase.get_phase().generate_dot_file("../imgs/Ping_phase_img_corrected")
    m.Ping_Phase.get_phase().print_model_information()
    print("-------------------")
    print("Subscribe_Phase")
    m.Subscribe_Phase.get_phase().model_correction()
    m.Subscribe_Phase.get_phase().generate_dot_file("../imgs/Subscribe_phase_img_corrected")
    m.Subscribe_Phase.get_phase().print_model_information()
    print("-------------------")
    print("Unsubscribe_Phase")
    m.Unsubscribe_Phase.get_phase().model_correction()
    m.Unsubscribe_Phase.get_phase().generate_dot_file("../imgs/Unsubscribe_phase_img_corrected")
    m.Unsubscribe_Phase.get_phase().print_model_information()
    print("-------------------")
    print("Disconnect_Phase")
    m.Disconnect_Phase.get_phase().model_correction()
    m.Disconnect_Phase.get_phase().generate_dot_file("../imgs/Disconnect_phase_img_corrected")
    m.Disconnect_Phase.get_phase().print_model_information()

    print("-------------------")
    print("Interprocedual")
    m.print_model_information()
    #
    # print(m.generate_mqtt_sequence())
