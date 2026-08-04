from mqtt_coder.connect import Connect
from mqtt_coder.packet import Packet
from mqtt_coder.packet import packetTest
from mqtt_coder.properties import Properties, constraint_declared_property_length
import random
import binascii
from mqtt_coder import global_var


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

class PublishFixedHeader(Packet):
    def __init__(self, packet_parameters = None):
        super().__init__()

        #self.dup = random.getrandbits(1)
        #self.qos = min(2, random.getrandbits(2))
        # self.dup = 0    #MPinspector不支持
        # self.qos = 0
        # self.retain = random.getrandbits(1)

        if packet_parameters:
            self.qos = packet_parameters['Qos']
            # self.qos = 1
            self.retain = packet_parameters['Retain']
            self.dup = packet_parameters['Dup']
            # self.retain = 0
        else:
            self.retain = random.getrandbits(1)
            self.dup = random.getrandbits(1)
            self.qos = min(2, random.getrandbits(2))
        
        payload_tmp = [0b11, self.dup, (self.qos >> 1) & 1, self.qos & 1, self.retain]

        self.payload = ["%.2x" % int("".join(bin(s)[2:] for s in payload_tmp), 2)]

class PublishVariableHeader(Packet):
    def __init__(self, fuzz_mode, qos, protocol_version, packet_parameters):
        super().__init__()

        # if fuzz_mode == 'radamsa_fuzz' or fuzz_mode == 'str_copy_fuzz':
        #     if 'topic' in template['fields'] and template['fields']['topic']['values'] is not None:
        #         topic_name = binascii.unhexlify(random.choice(tuple(template['fields']['topic']['values']))).decode()
        #         #print('original topic', topic_name)
        #         if fuzz_mode == 'radamsa_fuzz':
        #             topic_name = fuzzer_engine.radamsa_fuzz(topic_name)
        #             #print('radamsa_fuzz topic', topic_name)
        #         if fuzz_mode == 'str_copy_fuzz':
        #             topic_name = fuzzer_engine.str_copy_fuzz(topic_name)
        #             #print('str_copy_fuzz topic', topic_name)
        #
        #         self.topic_name_length = len(topic_name)
        #         self.topic_name = self.toEncodedString(None, self.topic_name_length, topic_name)
        #         #print('encode topic', topic_name)
        #     else:
        #         self.topic_name_length = random.randint(0, 30)
        #         self.topic_name = self.toEncodedString(None, self.topic_name_length)

        if fuzz_mode == 'state_fuzz':
            topic_name = packet_parameters['Topic']
            if topic_name is None:
                self.topic_name = None
            else:
                self.topic_name_length = len(topic_name)
                self.topic_name = self.toEncodedString(
                    None, self.topic_name_length, topic_name,
                    declaredLength=_constraint_declared_length(packet_parameters, "Topic"))
        else:
            self.topic_name_length = random.randint(0, 30)
            self.topic_name = self.toEncodedString(None, self.topic_name_length)
            self.payload.append(self.topic_name)

        if self.topic_name is not None:
            self.payload.append(self.topic_name)
        if fuzz_mode == "state_fuzz":
            # self.packet_id = self.fromValuetoBinaryData(None, 2, True, packet_parameters["Packet_Identifier"])
            self.packet_id = packet_parameters["Packet_Identifier"]
            # self.payload.append(self.packet_id)
        else:
            self.packet_id = self.toBinaryData(None, 2, True, 8)
        # self.payload.append(self.packet_id)

        # self.packet_id = self.toBinaryData(None, 2, True, 8)
        if self.packet_id is not None and (
                qos > 0 or _constraint_targets(packet_parameters, "Packet_Identifier")):
            self.payload.append(self.packet_id)

        if fuzz_mode == 'state_fuzz':
            # Client-to-server PUBLISH must not include server-added
            # Subscription Identifier.  Restrict state_fuzz properties to the
            # client-legal PUBLISH property set; otherwise a compliant seed can
            # be encoded as a malformed packet and Mosquitto replies with
            # DISCONNECT 0x81 before PUBACK/PUBREC.
            allowed_properties = [0x01, 0x02, 0x23, 0x08, 0x09, 0x26, 0x03]
            if _constraint_targets(packet_parameters, "Subscription_Identifier"):
                allowed_properties.append(0x0b)
            self.properties = Properties(allowed_properties,
                                         packet_parameters["Property"], fuzz_mode,
                                         constraint_declared_property_length(packet_parameters))
        else:
            self.properties = Properties([0x01, 0x02, 0x23, 0x08, 0x09, 0x26, 0x0b, 0x03], None, fuzz_mode)

        if protocol_version == 5:
            self.payload.append(self.properties.toString())

        order = packet_parameters.get("Variable_Header_Order")
        if fuzz_mode == "state_fuzz" and isinstance(order, (list, tuple)):
            fields = {
                "Topic": self.topic_name,
                "Packet_Identifier": self.packet_id if qos > 0 else None,
                "Properties": self.properties.toString() if protocol_version == 5 else None,
            }
            self.payload = [fields[name] for name in order if fields.get(name) is not None]
    

class Publish(Packet):
    def __init__(self, fuzz_mode, packet_parameters, protocol_version = None):
        super().__init__()

        if protocol_version is None:
            protocol_version = random.randint(3, 5)

        if fuzz_mode == 'state_fuzz':
            self.fixed_header = PublishFixedHeader(packet_parameters)
        else:
            self.fixed_header = PublishFixedHeader()
        
        self.variable_header = PublishVariableHeader(fuzz_mode, self.fixed_header.qos, protocol_version, packet_parameters)

        if fuzz_mode == 'state_fuzz':
            publish_msg = packet_parameters['Msg']
            self.publish_message_length = len(publish_msg)
            self.publish_message = self.getAlphanumHexString(self.publish_message_length, userstring=publish_msg)
            # self.publish_message = ''.join(["%.2x" % ord(c) for c in publish_msg])

        # elif 'value' in template['fields'] and template['fields']['value']['values'] is not None:
        #     publish_msg = binascii.unhexlify(random.choice(tuple(template['fields']['value']['values']))).decode()
        #
        #     if fuzz_mode == 'radamsa_fuzz':
        #         publish_msg = fuzzer_engine.radamsa_fuzz(publish_msg)
        #     if fuzz_mode == 'str_copy_fuzz':
        #         publish_msg = fuzzer_engine.str_copy_fuzz(publish_msg)
            #这里不对gen_topic_critical_bytes模式的payload做处理，保留原始payload，仅测试topic。
        #
        #     self.publish_message_length = len(publish_msg)
        #     self.publish_message = self.getAlphanumHexString(self.publish_message_length, userstring=publish_msg)
        else:
            self.publish_message_length = random.randint(0, 100)
            self.publish_message = self.getAlphanumHexString(self.publish_message_length)

        remaining_length = self.variable_header.getByteLength() + self.publish_message_length
        
        # if global_var.length_error == 1:
        #     self.payload = 'error'
        #     global_var.length_error = 0
        # else:
        self.payload = [self.fixed_header.toString(), self.toVariableByte("%x" % remaining_length), self.variable_header.toString(), self.publish_message]

if __name__ == "__main__":
    packetTest([Connect, Publish], 300)
