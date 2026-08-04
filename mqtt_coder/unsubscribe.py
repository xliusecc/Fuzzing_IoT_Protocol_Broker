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

class UnsubscribePayload(Packet):
    def __init__(self,fuzz_mode, packet_parameters, protocol_version):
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
            #     topic_name = fuzzer_engine.gen_topic_critical_bytes()
            #     topic_name_length = len(topic_name)
            #     topic_name = self.toEncodedString(None, topic_name_length, topic_name)
            # topicLength = random.randint(0, 30)
            # topic = self.toEncodedString(None, topicLength)
            self.payload.append(topic_name)

class UnsubscribeVariableHeader(Packet):
    def __init__(self, fuzz_mode, packet_parameters, protocol_version):
        super().__init__()

        if fuzz_mode == "state_fuzz":
            # self.packet_identifier = self.fromValuetoBinaryData(None, 2, True, packet_parameters["Packet_Identifier"])
            self.packet_identifier = packet_parameters["Packet_Identifier"]
            self.payload.append(self.packet_identifier)
        else:
            self.packet_identifier = self.toBinaryData(None, 2, True)
            self.payload.append(self.packet_identifier)

        # self.properties = Properties([0x26], packet_parameters, fuzz_mode)
        if fuzz_mode == "state_fuzz":
            self.properties = Properties(
                None, packet_parameters["Property"], fuzz_mode,
                constraint_declared_property_length(packet_parameters))
        else:
            self.properties = Properties([0x0b, 0x26], None, fuzz_mode)

        if protocol_version == 5:
            self.payload.append(self.properties.toString())

class Unsubscribe(Packet):
    def __init__(self, fuzz_mode, packet_parameters, protocol_version = None):
        super().__init__()

        if protocol_version is None:
            protocol_version = random.randint(3, 5)

        self.fixed_header = "a2"
        self.variable_header = UnsubscribeVariableHeader(fuzz_mode, packet_parameters, protocol_version)
        self.unsubscribe_payload = UnsubscribePayload(fuzz_mode, packet_parameters, protocol_version)

        remaining_length = self.variable_header.getByteLength() + self.unsubscribe_payload.getByteLength()

        # if global_var.length_error == 1:
        #     self.payload = 'error'
        #     global_var.length_error = 0
        # else:
        self.payload = self.payload = [self.fixed_header, self.toVariableByte("%x" % remaining_length), self.variable_header.toString(), self.unsubscribe_payload.toString()]
        
        
if __name__ == "__main__":
    packetTest([Connect, Unsubscribe], 300)
