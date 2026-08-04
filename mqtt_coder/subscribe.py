from mqtt_coder.connect import Connect
from mqtt_coder.packet import Packet
from mqtt_coder.packet import packetTest
from mqtt_coder.properties import Properties, constraint_declared_property_length
import random
import binascii
from mqtt_coder import global_var


def _constraint_declared_length(packet_parameters, parameter_name):
    context = packet_parameters.get("__constraint_mutation__", {})
    constraint = context.get("constraint", {}) if isinstance(context, dict) else {}
    if isinstance(constraint, dict) and constraint.get("ParameterName") == parameter_name:
        return context.get("declared_length")
    return None

class SubscribePayload(Packet):
    def __init__(self, fuzz_mode, packet_parameters, protocol_version):
        super().__init__()
        if fuzz_mode == 'state_fuzz':
            self.numTopics = packet_parameters['TopicNums']
        else:
            self.numTopics = random.randint(0, 10)

        for i in range(self.numTopics):
            # if fuzz_mode == 'radamsa_fuzz' or fuzz_mode == 'str_copy_fuzz':
            #     if 'topic' in template['fields'] and template['fields']['topic']['values'] is not None:
            #         topic_name = binascii.unhexlify(random.choice(tuple(template['fields']['topic']['values']))).decode()
            #
            #         if fuzz_mode == 'radamsa_fuzz':
            #             topic_name = fuzzer_engine.radamsa_fuzz(topic_name)
            #         if fuzz_mode == 'str_copy_fuzz':
            #             topic_name = fuzzer_engine.str_copy_fuzz(topic_name)
            #
            #         topic_name_length = len(topic_name)
            #         topic_name = self.toEncodedString(None, topic_name_length, topic_name)
            #     else:
            #         topic_name_length = random.randint(0, 30)
            #         topic_name = self.toEncodedString(None, topic_name_length)
            if fuzz_mode == 'state_fuzz':
                topic_name = packet_parameters['Topic']
                topic_name_length = len(topic_name)
                topic_name = self.toEncodedString(
                    None, topic_name_length, topic_name,
                    declaredLength=_constraint_declared_length(packet_parameters, "Topic"))
            else:
                topicLength = random.randint(0, 30)
                topic_name = self.toEncodedString(None, topicLength)

            # if "topic" in template['fields'] and template['fields']['topic']['values'] is not None:
            #     topic_value = binascii.unhexlify(random.choice(tuple(template['fields']['topic']['values']))).decode()
            #     topicLength = len(topic_value)
            #     topic = self.toEncodedString(None, topicLength, topic_value)
            # else:
            #     topicLength = random.randint(0, 30)
            #     topic = self.toEncodedString(None, topicLength)
            self.payload.append(topic_name)

            # if "QOS" in template["fields"] and template['fields']['QOS']['values'] is not None:
            #     topic_qos = random.choice(tuple(template['fields']['QOS']['values']))
            # else:
            #     topic_qos = random.randint(0, 2)
            if fuzz_mode == 'state_fuzz':
                topic_qos = packet_parameters['Qos']
            else:
                topic_qos = random.randint(0, 2)

            if fuzz_mode == 'state_fuzz':
                no_local = packet_parameters['NoLocal']
                retain_as_published = packet_parameters['RetainAsPublished']
                retain_handling = packet_parameters['RetainHandling']
            else:
                no_local = random.randint(0, 1)
                retain_as_published = random.randint(0, 1)
                retain_handling = random.randint(0, 2)

            if protocol_version < 5:
                no_local = 0
                retain_as_published = 0
                retain_handling = 0
            
            subscription_options_tmp = [0b00, (retain_handling >> 1) & 1, retain_handling & 1, retain_as_published, no_local, (topic_qos >> 1) & 1, topic_qos & 1]

            subscription_options = ["%.2x" % int("".join(bin(s)[2:] for s in subscription_options_tmp), 2)]
            
            self.payload.append(subscription_options)

class SubscribeVariableHeader(Packet):
    def __init__(self, fuzz_mode, packet_parameters, protocol_version):
        super().__init__()

        if fuzz_mode == "state_fuzz":
            # self.packet_identifier = self.fromValuetoBinaryData(None, 2, True, packet_parameters["Packet_Identifier"])
            self.packet_identifier = packet_parameters["Packet_Identifier"]
            self.payload.append(self.packet_identifier)
        else:
            self.packet_identifier = self.toBinaryData(None, 2, True)
            self.payload.append(self.packet_identifier)

        # self.packet_identifier = self.toBinaryData(None, 2, True)
        # self.payload.append(self.packet_identifier)

        # self.properties = Properties([0x0b, 0x26], packet_parameters, fuzz_mode)
        if fuzz_mode == "state_fuzz":
            self.properties = Properties(
                None, packet_parameters["Property"], fuzz_mode,
                constraint_declared_property_length(packet_parameters))
        else:
            self.properties = Properties([0x0b, 0x26], None, fuzz_mode)

        if protocol_version == 5:
            self.payload.append(self.properties.toString())

class Subscribe(Packet):
    def __init__(self, fuzz_mode, packet_parameters, protocol_version = None):
        super().__init__()

        if protocol_version is None:
            protocol_version = random.randint(3, 5)

        self.fixed_header = "82"
        self.variable_header = SubscribeVariableHeader(fuzz_mode, packet_parameters, protocol_version)
        self.subscribe_payload = SubscribePayload(fuzz_mode, packet_parameters, protocol_version)

        remaining_length = self.variable_header.getByteLength() + self.subscribe_payload.getByteLength()
        # if global_var.length_error == 1:
        #     self.payload = 'error'
        #     global_var.length_error = 0
        # else:
        self.payload = [self.fixed_header, self.toVariableByte("%x" % remaining_length), self.variable_header.toString(), self.subscribe_payload.toString()]
        
if __name__ == "__main__":
    packetTest([Connect, Subscribe], 300)
