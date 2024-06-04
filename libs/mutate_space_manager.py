from mqtt_coder.connect import Connect
from mqtt_coder.connack import Connack
from mqtt_coder.publish import Publish
from mqtt_coder.puback import Puback
from mqtt_coder.pubrec import Pubrec
from mqtt_coder.pubrel import Pubrel
from mqtt_coder.pubcomp import Pubcomp
from mqtt_coder.subscribe import Subscribe
from mqtt_coder.suback import Suback
from mqtt_coder.unsubscribe import Unsubscribe
from mqtt_coder.unsuback import Unsuback
from mqtt_coder.pingreq import Pingreq
from mqtt_coder.pingresp import Pingresp
from mqtt_coder.disconnect import Disconnect
# from mqtt_coder.auth import Auth
from coap_coder.coap_msg_encoder import PUT_CoAP_Msg, Observe_CoAP_Msg

import json
import random
from func_timeout import func_set_timeout
import pydot
import yaml
import binascii
from libs.config import config
# from libs.fuzzer_engine import MQTT_Mutator


class Mutate_Space:
    # mutate_manager = None
    def select_parameter(self):
        # 依据概率选择参数
        parameters = self.packet_parameters.keys()
        parameters_pool = []
        for para in parameters:
            for count in range(self.ms_parameters[para]):
                parameters_pool.append(para)
        # self.mutated_parameters['parameter_name'] = random.choice(parameters_pool)
        return random.choice(parameters_pool)

    def update_score(self, parameter_name, score):
        self.ms_parameters[parameter_name] = score

    def get_score(self, parameter_name):
        return self.ms_parameters[parameter_name]

    def caculate_score(self):
        pass

    # def process_mutate_parameters(self):
    #     if self.mutated_state == 0 or 2:
    #         return self.packet_parameters
    #     elif self.mutated_state == 1:
    #         mutate_parameter = self.select_parameter()
    #         mutated_value = self.mutate_manager.select_mutator(mutate_parameter, self.packet_parameters[mutate_parameter])
    #         # mutated_value = MQTT_Mutator()
    #         temp_parameters = self.packet_parameters
    #         temp_parameters[mutate_parameter] = mutated_value
    #         return temp_parameters


class CoAP_Mutate_Space(Mutate_Space):
    protocol_version = None
    protocol_host = '127.0.0.1'
    protocol_port = 5683    # attention: coap coder request port as int

    def __init__(self, ms_name):
        packet_properties = Info_Reader.read_coap_mpinspector_yaml()
        self.ms_name = ms_name  # OBSERVE/PUT
        self.protocol_port = int(packet_properties['port'])
        self.protocol_host = packet_properties['host']
        self.ms_parameters = dict()
        self.packet_parameters = dict()

        # if ms_name == 'GET_CON':
        self.packet_parameters['clientId'] = packet_properties['clientId']
        self.packet_parameters['topic'] = packet_properties['topic']
        self.packet_parameters['payload'] = packet_properties['payload']
        self.packet_parameters['url'] = packet_properties['url']
        self.packet_parameters['path'] = self.packet_parameters["url"] + \
                                         self.packet_parameters["topic"] + \
                                         "?c=" + \
                                         self.packet_parameters["clientId"]

    def transfor_to_packet(self, modified_parameters = None):
        if modified_parameters is not None:
            if self.ms_name == "OBSERVE":
                pkt = Observe_CoAP_Msg(modified_parameters).gen_request()
            elif self.ms_name == "PUT":
                pkt = PUT_CoAP_Msg(modified_parameters).gen_request()
        else:
            if self.ms_name == "OBSERVE":
                pkt = Observe_CoAP_Msg(self.packet_parameters).gen_request()
            elif self.ms_name == "PUT":
                pkt = PUT_CoAP_Msg(self.packet_parameters).gen_request()
        return pkt


class MQTT_Mutate_Space(Mutate_Space):
    protocol_version = None
    protocol_host = '127.0.0.1'
    protocol_port = '1883'

    def __init__(self, ms_name):
        packet_properties = Info_Reader.read_mqtt_mpinspector_yaml()
        self.ms_name = ms_name
        self.protocol_version = packet_properties['mqttVersion']
        self.protocol_port = packet_properties['port']
        self.protocol_host = packet_properties['host']
        self.mutated_state = 0  # 0:未变异 1:参数变异 2:序列变异
        self.ms_parameters = dict()
        self.packet_parameters = dict()

        if ms_name == 'PUBLISH':
            # [0x01, 0x02, 0x23, 0x08, 0x09, 0x26, 0x0b, 0x03]
            self.ms_parameters['Msg'] = int(config['Mutator']['Publish_Msg'])
            self.ms_parameters['Topic'] = int(config['Mutator']['Publish_Topic'])
            self.ms_parameters['Qos'] = int(config['Mutator']['Publish_Qos'])
            self.ms_parameters['Index'] = int(config['Mutator']['Publish_Index'])
            self.ms_parameters['Retain'] = int(config['Mutator']['Publish_Retain'])
            self.ms_parameters['Dup'] = int(config['Mutator']['Publish_Dup'])

            self.packet_parameters['Msg'] = packet_properties['pub_defaults']['payload']['data']
            self.packet_parameters['Topic'] = packet_properties['pub_defaults']['topic']
            self.packet_parameters['Qos'] = int(packet_properties['pub_defaults']['qos'])
            self.packet_parameters['Retain'] = int(packet_properties['pub_defaults']['retain'])
            self.packet_parameters['Dup'] = 0
            self.packet_parameters["Packet_Identifier"] = None
            self.packet_parameters["Payload_Format_Indicator"] = None
            self.packet_parameters["Message_Expiry_Interval"] = None
            self.packet_parameters["Topic_Alias"] = None
            self.packet_parameters["Response_Topic"] = None
            self.packet_parameters["Correlation_Data"] = None
            self.packet_parameters["User_Property"] = None
            self.packet_parameters["Subscription_Identifier"] = None
            self.packet_parameters["Content_Type"] = None

        elif ms_name == 'SUBSCRIBE':
            self.ms_parameters['Topic'] = int(config['Mutator']['Subscribe_Topic'])
            self.ms_parameters['Qos'] = int(config['Mutator']['Subscribe_Qos'])
            self.ms_parameters['Index'] = int(config['Mutator']['Subscribe_Index'])
            self.ms_parameters['TopicNums'] = int(config['Mutator']['Subscribe_TopicNums'])
            self.ms_parameters['NoLocal'] = int(config['Mutator']['Subscribe_NoLocal'])
            self.ms_parameters['RetainAsPublished'] = int(config['Mutator']['Subscribe_RetainAsPublished'])
            self.ms_parameters['RetainHandling'] = int(config['Mutator']['Subscribe_RetainHandling'])

            self.packet_parameters['Topic'] = packet_properties['sub_defaults']['topic']
            self.packet_parameters['Qos'] = int(packet_properties['sub_defaults']['qos'])
            self.packet_parameters['NoLocal'] = 1
            self.packet_parameters['RetainAsPublished'] = 0
            self.packet_parameters['RetainHandling'] = 0
            self.packet_parameters['TopicNums'] = 1
            self.packet_parameters["Packet_Identifier"] = None
            self.packet_parameters["Subscription_Identifier"] = None
            self.packet_parameters["User_Property"] = None

        elif ms_name == 'UNSUBSCRIBE':
            self.ms_parameters['Topic'] = int(config['Mutator']['Unsubscribe_Topic'])
            self.ms_parameters['Qos'] = int(config['Mutator']['Unsubscribe_Qos'])
            self.ms_parameters['Index'] = int(config['Mutator']['Unsubscribe_Index'])
            self.ms_parameters['TopicNums'] = int(config['Mutator']['Unsubscribe_TopicNums'])

            self.packet_parameters['Topic'] = packet_properties['unsub_defaults']['topic']
            self.packet_parameters['Qos'] = packet_properties['unsub_defaults']['qos']
            self.packet_parameters['TopicNums'] = 1
            self.packet_parameters["Packet_Identifier"] = None
            self.packet_parameters["User_Property"] = None

        elif ms_name == 'CONNECT':
            # [0x11, 0x21, 0x27, 0x22, 0x19, 0x17, 0x26, 0x15, 0x16]
            self.packet_parameters['UsernameFlag'] = int('username' in packet_properties)
            self.packet_parameters['PasswordFlag'] = int('password' in packet_properties)
            self.packet_parameters['WillretainFlag'] = int('will_retian' in packet_properties)
            self.packet_parameters['WillFlag'] = int('will' in packet_properties)
            self.packet_parameters['CleanStart'] = 1
            self.packet_parameters['Reserved'] = 0
            self.packet_parameters['ClientId'] = packet_properties['clientId']
            self.packet_parameters['WillTopic'] = packet_properties['will']['topic']
            self.packet_parameters['WillPayload'] = packet_properties['will']['payload']
            self.packet_parameters['Willqos'] = packet_properties['will']['qos']
            # self.packet_parameters['KeepAlive'] = 5

            self.packet_parameters['Username'] = packet_properties['username']
            self.packet_parameters['Password'] = packet_properties['password']['data']

            self.packet_parameters["Session_Expiry_Interval"] = None
            self.packet_parameters["Receive_Maximum"] = None
            self.packet_parameters["Maximum_Packet_Size"] = None
            self.packet_parameters["Topic_Alias_Maximum"] = None
            self.packet_parameters["Request_Response_Information"] = None
            self.packet_parameters["Request_Problem_Information"] = None
            self.packet_parameters["User_Property"] = None
            self.packet_parameters["Authentication_Method"] = None
            self.packet_parameters["Authentication_Data"] = None
        elif ms_name == 'CONNACK':
            self.packet_parameters["ReturnCode"] = None
            self.packet_parameters["Acknowledgement_Flags"] = None
            self.packet_parameters["Session_Expiry_Interval"] = None
            self.packet_parameters["Receive_Maximum"] = None
            self.packet_parameters["Maximum_Qos"] = None
            self.packet_parameters["Retain_Available"] = None
            self.packet_parameters["Maximum_Packet_Size"] = None
            self.packet_parameters["Assigned_Client_Identifier"] = None
            self.packet_parameters["Topic_Alias_Maximum"] = None
            self.packet_parameters["User_Property"] = None
            self.packet_parameters["Wildcard_Subscription_Available"] = None
            self.packet_parameters["Subscription_Identifiers_Available"] = None
            self.packet_parameters["Server_Keepalive"] = None
            self.packet_parameters["Response_Information"] = None
            self.packet_parameters["Server_Reference"] = None
            self.packet_parameters["Authentication_Method"] = None
            self.packet_parameters["Authentication_Data"] = None
            self.packet_parameters["Session_Present"] = None
        elif ms_name == 'PUBACK':
            self.packet_parameters["Packet_Identifier"] = None
            self.packet_parameters["Reason_Code"] = None
        elif ms_name == 'PUBREC':
            self.packet_parameters["Packet_Identifier"] = None
            self.packet_parameters["Reason_Code"] = None
        elif ms_name == 'PUBREL':
            self.packet_parameters["Packet_Identifier"] = None
            self.packet_parameters["Reason_Code"] = None
        elif ms_name == 'PUBCOMP':
            self.packet_parameters["Packet_Identifier"] = None
            self.packet_parameters["Reason_Code"] = None
        elif ms_name == 'SUBACK':
            self.packet_parameters["Packet_Identifier"] = None
            self.packet_parameters["Reason_Code"] = None
        elif ms_name == 'UNSUBACK':
            self.packet_parameters["Num_Reason_Code"] = None
            self.packet_parameters["Packet_Identifier"] = None
            self.packet_parameters["Reason_Code"] = None
        elif ms_name == 'PINGREQ':
            pass
        elif ms_name == 'PINGRESP':
            pass
        elif ms_name == 'DISCONNECT':
            self.packet_parameters["Reason_Code"] = None
            self.packet_parameters["Session_Expiry_Interval"] = None
            self.packet_parameters["Request_Problem_Information"] = None
            self.packet_parameters["User_Property"] = None
            self.packet_parameters["Server_Reference"] = None
        elif ms_name == 'AUTH':
            self.packet_parameters["Reason_Code"] = None
            self.packet_parameters["Authentication_Method"] = None
            self.packet_parameters["Authentication_Data"] = None
            self.packet_parameters["Reason_String"] = None
            self.packet_parameters["User_Property"] = None

    @func_set_timeout(0.5)
    def transfor_to_packet(self, modified_parameters=None):
        if modified_parameters is None:
            parameters = self.packet_parameters
        else:
            parameters = modified_parameters
        if self.ms_name == 'PUBLISH':
            pkt = Publish('state_fuzz', parameters, self.protocol_version).toString()
        elif self.ms_name == 'SUBSCRIBE':
            pkt = Subscribe('state_fuzz', parameters, self.protocol_version).toString()
        elif self.ms_name == 'UNSUBSCRIBE':
            pkt = Unsubscribe('state_fuzz', parameters, self.protocol_version).toString()
        elif self.ms_name == 'CONNECT':
            pkt = Connect('state_fuzz', parameters, self.protocol_version).toString()
        elif self.ms_name == 'DISCONNECT':
            pkt = Disconnect(self.protocol_version).toString()
        elif self.ms_name == 'CONNACK':
            pkt = Connack(self.protocol_version).toString()
        # 补充剩余的报文
        elif self.ms_name == 'PUBACK':
            pkt = Puback(self.protocol_version).toString()
        elif self.ms_name == 'PUBREC':
            pkt = Pubrec(self.protocol_version).toString()
        elif self.ms_name == 'PUBREL':
            pkt = Pubrel(self.protocol_version).toString()
        elif self.ms_name == 'PUBCOMP':
            pkt = Pubcomp(self.protocol_version).toString()
        elif self.ms_name == 'SUBACK':
            pkt = Suback(self.protocol_version).toString()
        elif self.ms_name == 'UNSUBACK':
            pkt = Unsuback(self.protocol_version).toString()
        elif self.ms_name == 'PINGREQ':
            pkt = Pingreq(self.protocol_version).toString()
        elif self.ms_name == 'PINGRESP':
            pkt = Pingresp(self.protocol_version).toString()

        if self.mutated_state == 2:
            pass

        return pkt
    
    def read_packet_property(self):
        pass


class Mutate_Space_Manager:
    # mutate_space = []
    msm_token = ''     # 校验是否是同一个Mutate_Space_Manager

    def __init__(self, packet_list):
        ms_index = 0
        self.mutate_space = []
        for pkt_ms in packet_list:
            self.mutate_space.append(pkt_ms)
            self.msm_token += pkt_ms.ms_name
            self.mutate_space[ms_index].ms_parameters_energy['Index'] = ms_index + 1
            ms_index += 1

    def select_packet(self):
        # 依据概率选择报文
        packet_pool = []
        for pkt in self.mutate_space:
            if pkt.ms_name == 'CONNECT':
                continue
            for count in range(pkt.ms_parameters_energy['Index']):
                packet_pool.append(pkt)
        selected_ms = random.choice(packet_pool)
        selected_ms.mutated_state = 1
        return self.mutate_space.index(selected_ms)

    def sequence_mutator(self):
        sequence_mutation_ratio = float(config['Fuzzer']['Sequence_Mutation_Ratio'])
        for ms in self.mutate_space:
            if random.random() < sequence_mutation_ratio:
                pass


# 自定义比较函数，用来比较两个列表是否相等
# def list_equal(lst1, lst2):
#     if len(lst1) != len(lst2):
#         return False
#     for i in range(len(lst1)):
#         if type(lst1[i]) != type(lst2[i]) or lst1[i].ms_name != lst2[i].ms_name:
#             return False
#     return True


class Info_Reader:
    @staticmethod
    def read_mqtt_mpinspector_yaml():
        with open(config['Fuzzer']['MQTT_MPInspector_yaml'], encoding='utf-8') as mp_yaml:
            data = yaml.load(mp_yaml, Loader=yaml.FullLoader)  # 读取yaml文件
            return data

    @staticmethod
    def read_coap_mpinspector_yaml():
        with open(config['Fuzzer']['CoAP_MPInspector_yaml'], encoding='utf-8') as mp_yaml:
            data = yaml.load(mp_yaml, Loader=yaml.FullLoader)  # 读取yaml文件
            return data

    @staticmethod
    def read_state_machine():
        graphs = pydot.graph_from_dot_file(config['Fuzzer']['State_Machine'])
        return graphs

    @staticmethod
    def read_state_trans_rate():
        return float(config['Fuzzer']['State_Trans_Rate'])
    @staticmethod
    def save_to_disk(state_templates):
        with open(config['Output']['State_Templates'], 'w') as outfile:
            json.dump(state_templates, outfile, indent=4, cls=OwnEncoder)

class OwnEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, set):
            return list(obj)
        if isinstance(obj, bytes):
            return binascii.hexlify(obj).decode('utf-8')
        return json.JSONEncoder.default(self, obj)


if __name__ == '__main__':
    # d1 = [Mutate_Space('Publish'), Mutate_Space('Publish')]
    # d2 = [Mutate_Space('Publish'), Mutate_Space('Publish')]
    # d3 = [[Mutate_Space('Publish'), Mutate_Space('Subscribe')]]
    # d3.append(d2)
    #
    # print(list_equal(d1, d2))
    # print(is_list_contain(d1, d3))
    # packet_properties = State_Info_Reader.read_mpinspector_yaml()
    # print(int('dup' in packet_properties['pub_defaults']))
    # print(packet_properties['pub_defaults']['dup'])
    class A:
        def __init__(self, a):
            self.ms_name = a
