import random
import binascii
import string

from mqtt_coder.packet import Packet
from mqtt_coder.packet import packetTest
from mqtt_coder.properties import Properties, constraint_declared_property_length


def _constraint_targets(packet_parameters, parameter_name):
    context = packet_parameters.get("__constraint_mutation__", {})
    constraint = context.get("constraint", {}) if isinstance(context, dict) else {}
    return isinstance(constraint, dict) and constraint.get("ParameterName") == parameter_name


def _constraint_declared_length(packet_parameters, parameter_name):
    context = packet_parameters.get("__constraint_mutation__", {})
    constraint = context.get("constraint", {}) if isinstance(context, dict) else {}
    if isinstance(constraint, dict) and constraint.get("ParameterName") == parameter_name:
        return context.get("declared_length")
    return None

class ConnectFlags(Packet):
    def __init__(self, packet_parameters, fuzz_mode):
        if fuzz_mode == 'state_fuzz':
            self.username_flag = packet_parameters['UsernameFlag']
        else:
            self.username_flag = random.getrandbits(1)
        # elif fuzz_mode == "random_connect_fuzz":
        #     if 'usernameflag' in template['fields'] and template['fields']['usernameflag']['values'] is not None:
        #         self.username_flag = random.choice(tuple(template['fields']['usernameflag']['values']))
        #         self.username_flag = fuzzer_engine.connect_mutate(self.username_flag, template['fields']['usernameflag']['type'])
        #     else:
        #         self.username_flag = random.getrandbits(1)
        
        # if 'passwordflag' in template['fields']:
        #     self.password_flag = random.choice(tuple(template['fields']['passwordflag']['values']))
        # else:
        #     self.password_flag = random.getrandbits(1)

        if fuzz_mode == 'state_fuzz':
            self.password_flag = packet_parameters['PasswordFlag']
        else:
            self.password_flag = random.getrandbits(1)
        # elif fuzz_mode == "random_connect_fuzz":
        #     if 'passwordflag' in template['fields'] and template['fields']['passwordflag']['values'] is not None:
        #         self.password_flag = random.choice(tuple(template['fields']['passwordflag']['values']))
        #         self.password_flag = fuzzer_engine.connect_mutate(self.password_flag, template['fields']['passwordflag']['type'])
        #     else:
        #         self.password_flag = random.getrandbits(1)

        # if 'willretainflag' in template['fields']:
        #     self.will_retain = random.choice(tuple(template['fields']['willretainflag']['values']))
        # else:
        #     self.will_retain = random.getrandbits(1)

        if fuzz_mode == 'state_fuzz':
            self.will_retain = packet_parameters['WillretainFlag'] #MPInspector似乎不支持该选项
        else:
            self.will_retain = random.getrandbits(1)
        # elif fuzz_mode == "random_connect_fuzz":
        #     if 'willretainflag' in template['fields'] and template['fields']['willretainflag']['values'] is not None:
        #         self.will_retain = random.choice(tuple(template['fields']['willretainflag']['values']))
        #         self.will_retain = fuzzer_engine.connect_mutate(self.will_retain, template['fields']['willretainflag']['type'])
        #     else:
        #         self.will_retain = random.getrandbits(1)
        
        # if 'willQOSflag' in template['fields']:
        #     self.will_qos = random.choice(tuple(template['fields']['willQOSflag']['values']))
        # else:
        #     self.will_qos = min(2, random.getrandbits(2))

        if fuzz_mode == 'state_fuzz':
            self.will_qos = packet_parameters['Willqos']
        else:
            self.will_qos = random.getrandbits(1)
        # elif fuzz_mode == "random_connect_fuzz":
        #     if 'willQOSflag' in template['fields'] and template['fields']['willQOSflag']['values'] is not None:
        #         self.will_qos = random.choice(tuple(template['fields']['willQOSflag']['values']))
        #         self.will_qos = fuzzer_engine.connect_mutate(self.will_qos, template['fields']['willQOSflag']['type'])
        #     else:
        #         self.will_qos = random.getrandbits(1)
        #
        # if 'willflag' in template['fields']:
        #     self.will_flag = random.choice(tuple(template['fields']['willflag']['values']))
        # else:
        #     self.will_flag = random.getrandbits(1)

        if fuzz_mode == 'state_fuzz':
            self.will_flag = packet_parameters['WillFlag']
        else:
            self.will_flag = random.getrandbits(1)
        # elif fuzz_mode == "random_connect_fuzz":
        #     if 'willflag' in template['fields'] and template['fields']['willflag']['values'] is not None:
        #         self.will_flag = random.choice(tuple(template['fields']['willflag']['values']))
        #         self.will_flag = fuzzer_engine.connect_mutate(self.will_flag, template['fields']['willflag']['type'])
        #     else:
        #         self.will_flag = random.getrandbits(1)

        # if 'cleansess' in template['fields']:
        #     self.clean_start = random.choice(tuple(template['fields']['cleansess']['values']))
        # else:
        #     self.clean_start = random.getrandbits(1)

        if fuzz_mode == 'state_fuzz':
            self.clean_start = packet_parameters['CleanStart']
        else:
            self.clean_start = random.getrandbits(1)
        # elif fuzz_mode == "random_connect_fuzz":
        #     if 'cleansess' in template['fields'] and template['fields']['cleansess']['values'] is not None:
        #         self.clean_start = random.choice(tuple(template['fields']['cleansess']['values']))
        #         self.clean_start = fuzzer_engine.connect_mutate(self.clean_start, template['fields']['cleansess']['type'])
        #     else:
        #         self.clean_start = random.getrandbits(1)

        # if 'reserved' in template['fields']:
        #     self.reserved = random.choice(tuple(template['fields']['reserved']['values']))
        # else:
        #     self.reserved = 0

        if fuzz_mode == 'state_fuzz':
            self.reserved = packet_parameters['Reserved']
        else:
            self.reserved = random.getrandbits(1)
        # elif fuzz_mode == "random_connect_fuzz":
        #     if 'reserved' in template['fields'] and template['fields']['reserved']['values'] is not None:
        #         self.reserved = random.choice(tuple(template['fields']['reserved']['values']))
        #         self.reserved = fuzzer_engine.connect_mutate(self.reserved, template['fields']['reserved']['type'])
        #     else:
        #         self.reserved = random.getrandbits(1)
        
        payload_tmp = [self.username_flag, self.password_flag, self.will_retain, self.will_qos & 1, (self.will_qos >> 1) & 1, self.will_flag, self.clean_start, self.reserved]

        self.payload = ["%.2x" % int("".join(bin(s)[2:] for s in payload_tmp), 2)]

class ConnectVariableHeader(Packet):
    def __init__(self, protocol_version, packet_parameters, fuzz_mode):
        #self.template = template
        if protocol_version == 3:
            self.name = self.toEncodedString(None, 6, "MQIsdp")
        else:
            self.name = self.toEncodedString(None, 4, "MQTT")
        self.protocol_version = ["%.2x" % protocol_version]
        self.flags = ConnectFlags(packet_parameters, fuzz_mode)

        # if 'klive' in template['fields'] and template['fields']['klive']['values'] is not None:
        #     self.keepalive = template['fields']['klive']['values']
        # else:
        #     self.keepalive = self.toBinaryData(None, 2, True)

        self.keepalive = self.toBinaryData(None, 2, True)
        # white_list_dict = {
        #     "Session_Expiry_Interval": 0x11,
        #     "Receive_Max": 0x21,
        #     "Max_Packet_Size": 0x27,
        #     "Topic_Alias_Max": 0x22,
        #     "Request_Response_Information": 0x19,
        #     "Request_Problem_Information": 0x17,
        #     "User_Property": 0x26,
        #     "Authentication_Method": 0x15,
        #     "Authentication_Data": 0x16
        # }
        # white_list = []
        # for key, value in packet_parameters.items():
        #     if key in white_list_dict:
        #         white_list.append(value)
        # self.properties = Properties([0x11, 0x21, 0x27, 0x22, 0x19, 0x17, 0x26, 0x15, 0x16], packet_parameters, fuzz_mode)
        if fuzz_mode == 'state_fuzz':
            self.properties = Properties(
                None, packet_parameters["Property"], fuzz_mode,
                constraint_declared_property_length(packet_parameters))
        else:
            self.properties = Properties([0x11, 0x21, 0x27, 0x22, 0x19, 0x17, 0x26, 0x15, 0x16], None, fuzz_mode)

        self.payload = [self.name, self.protocol_version, self.flags.toList(), self.keepalive]

        if protocol_version == 5:
            self.payload.append(self.properties.toList())

class ConnectPayload(Packet):
    def __init__(self, header, packet_parameters, fuzz_mode):
        if fuzz_mode == 'state_fuzz':
            clientId = packet_parameters['ClientId']
            if clientId is None:
                self.clientid = None
            else:
                self.clientid_len = len(clientId)
                self.clientid = self.toEncodedString(
                    None, self.clientid_len, clientId,
                    declaredLength=_constraint_declared_length(packet_parameters, "ClientId"))
        else:
            self.clientid_len = random.randint(0, 30)
            self.clientid = self.toEncodedString(None, self.clientid_len)   
        # else:
        #     if 'clientId' in template['fields'] and template['fields']['clientId']['values'] is not None:
        #         clientId = binascii.unhexlify(random.choice(tuple(template['fields']['clientId']['values']))).decode()
        #         clientId = fuzzer_engine.connect_mutate(clientId, template['fields']['clientId']['type'])
        #         self.clientid_len = len(clientId)
        #         self.clientid = self.toEncodedString(None, self.clientid_len, clientId)
        #     else:
        #         self.clientid_len = random.randint(0, 30)
        #         self.clientid = self.toEncodedString(None, self.clientid_len)
        # white_list_dict = {
        #     "Will_Delay_Interval": 0x18,
        #     "Payload_Format_Indicator": 0x01,
        #     "Message_Expiry_Interval": 0x02,
        #     "Content_Type": 0x03,
        #     "Response_Topic": 0x08,
        #     "Correlation_Data": 0x09,
        #     "User_Property": 0x26
        # }
        # white_list = []
        # for key, value in packet_parameters.items():
        #     if key in white_list_dict:
        #         white_list.append(value)

        # self.will_properties = Properties([0x18, 0x01, 0x02, 0x03, 0x08, 0x09, 0x26], packet_parameters, fuzz_mode)
        if fuzz_mode == 'state_fuzz':
            self.will_properties = Properties(
                None, packet_parameters["WillProperty"], fuzz_mode,
                constraint_declared_property_length(
                    packet_parameters, "WillProperty_Length"))
        else:
            self.will_properties = Properties([0x18, 0x01, 0x02, 0x03, 0x08, 0x09, 0x26], None, fuzz_mode)

        if fuzz_mode == 'state_fuzz':
            self.will_topic = None
            self.will_payload = None
            if "WillTopic" in packet_parameters:
                will_topic = packet_parameters['WillTopic']
                if will_topic is None or len(will_topic) == 0:
                    self.will_topic = None
                else:
                    self.will_topic_length = len(will_topic)
                    self.will_topic = self.toEncodedString(
                        None, self.will_topic_length, will_topic,
                        declaredLength=_constraint_declared_length(
                            packet_parameters, "WillTopic"))
            if "WillPayload" in packet_parameters:
                will_payload = packet_parameters['WillPayload']
                if will_payload is None or len(will_payload) == 0:
                    self.will_payload = None
                else:
                    self.will_payload_length = len(will_payload)
                    self.will_payload = self.toEncodedString(None, self.will_payload_length, will_payload)
        else:
            self.will_topic_length = random.randint(0, 30)
            self.will_topic = self.toEncodedString(None, self.will_topic_length)
            self.will_payload_length = random.randint(0, 30)
            self.will_payload = self.toEncodedString(None, self.will_payload_length)
        # if fuzz_mode == 'state_fuzz':
        #     will_topic = packet_parameters['WillTopic']
        #     self.will_topic_length = len(will_topic)
        #     self.will_topic = self.toEncodedString(None, self.will_topic_length, will_topic)
        #     will_payload = packet_parameters['WillPayload']
        #     self.will_payload_length = len(will_payload)
        #     self.will_payload = self.toEncodedString(None, self.will_payload_length, will_payload)

        # if 'username' in header.template['fields'] and header.template['fields']['username']['values'] is not None:
        #     username = binascii.unhexlify(random.choice(tuple(header.template['fields']['username']['values']))).decode()
        #     self.username_length = len(username)
        #     self.username = self.toEncodedString(None, self.username_length, username)
        # else:
        #     self.username_length = random.randint(0, 30)
        #     self.username = self.toEncodedString(None, self.username_length)

        if fuzz_mode == 'state_fuzz':
            username = packet_parameters['Username']
            if username is None:
                self.username = None
            else:
                self.username_length = len(username)
                self.username = self.toEncodedString(None, self.username_length, username)
        else:
            self.username_length = random.randint(0, 30)
            self.username = self.toEncodedString(None, self.username_length)   
        # else:
        #     if 'username' in template['fields'] and template['fields']['username']['values'] is not None and len(template['fields']['username']['values']) > 0:
        #         username = binascii.unhexlify(random.choice(tuple(template['fields']['username']['values']))).decode()
        #         username = fuzzer_engine.connect_mutate(username, template['fields']['username']['type'])
        #         self.username_length = len(username)
        #         self.username = self.toEncodedString(None, self.username_length, username)
        #     else:
        #         self.username_length = random.randint(0, 30)
        #         self.username = self.toEncodedString(None, self.username_length)

        # if 'password' in header.template['fields'] and header.template['fields']['password']['values'] is not None:
        #     password = binascii.unhexlify(random.choice(tuple(header.template['fields']['username']['values']))).decode()
        #     self.password_length = len(password)
        #     self.password = self.toEncodedString(None, self.password_length, password)
        # else:
        #     self.password_length = random.randint(0, 30)
        #     self.password = self.toEncodedString(None, self.password_length)

        if fuzz_mode == 'state_fuzz':
            password = packet_parameters['Password']
            if password is None:
                self.password = None
            else:
                self.password_length = len(password)
                self.password = self.toEncodedString(None, self.password_length, password)
        else:
            self.password_length = random.randint(0, 30)
            self.password = self.toEncodedString(None, self.password_length)   
        # else:
        #     if 'password' in template['fields'] and template['fields']['password']['values'] is not None and len(template['fields']['username']['values']) > 0:
        #         password = binascii.unhexlify(random.choice(tuple(template['fields']['password']['values']))).decode()
        #         password = fuzzer_engine.connect_mutate(password, template['fields']['password']['type'])
        #         self.password_length = len(password)
        #         self.password = self.toEncodedString(None, self.password_length, password)
        #     else:
        #         self.password_length = random.randint(0, 30)
        #         self.password = self.toEncodedString(None, self.password_length)

        fields = {
            "ClientId": self.clientid,
            "WillProperties": self.will_properties.toList()
            if header.flags.will_flag == 1
            and int(header.protocol_version[0]) == 5
            and not _constraint_targets(packet_parameters, "WillProperties") else None,
            "WillTopic": self.will_topic if header.flags.will_flag == 1 else None,
            "WillPayload": self.will_payload if header.flags.will_flag == 1 else None,
            "Username": self.username if self.username is not None and (
                header.flags.username_flag == 1
                or _constraint_targets(packet_parameters, "Username")) else None,
            "Password": self.password if self.password is not None and (
                header.flags.password_flag == 1
                or _constraint_targets(packet_parameters, "Password")) else None,
        }
        canonical_order = [
            "ClientId", "WillProperties", "WillTopic", "WillPayload",
            "Username", "Password",
        ]
        requested_order = packet_parameters.get("Payload_Order", canonical_order)
        order = requested_order if isinstance(requested_order, list) else canonical_order
        self.payload = [fields[name] for name in order if name in fields and fields[name] is not None]

class Connect(Packet):
    def __init__(self, fuzz_mode, packet_parameters, protocol_version = None):
        super().__init__()

        #protocol_version
        # if 'protocolevel' in template['fields']:
        #     self.protocol_version = random.choice(tuple(template['fields']['protocolevel']['value']))
        # else:
        #     if protocol_version is None:
        #         protocol_version = random.randint(3, 5)

        #     self.protocol_version = protocol_version
        
        if protocol_version is None:
            protocol_version = random.randint(3, 5)
        self.protocol_version = protocol_version

        self.fixed_header = ["%.2x" % 0b10000]
        self.variable_header = ConnectVariableHeader(self.protocol_version, packet_parameters, fuzz_mode)
        self.connect_payload = ConnectPayload(self.variable_header, packet_parameters, fuzz_mode)

        remaining_length = self.variable_header.getByteLength() + self.connect_payload.getByteLength()
        
        self.payload = [self.fixed_header, self.toVariableByte("%x" % remaining_length), self.variable_header.toList(), self.connect_payload.toList()]

if __name__ == "__main__":
    packetTest([Connect], 10)
