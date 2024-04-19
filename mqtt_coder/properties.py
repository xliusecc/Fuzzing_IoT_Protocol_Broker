from mqtt_coder.packet import Packet
import random

class Properties(Packet):

    def conditionalAppend(self, whitelist, code, packet):
        if whitelist is None or code in whitelist:
            self.appendPayloadRandomly(packet)

    def __init__(self, whitelist = None, parameter_dict = None):
        super().__init__()
        self.match_property_code(parameter_dict)
        
        # self.payload_format_indicator = self.toBinaryData(0x01, 1, True)
        self.payload_format_indicator = self.fromValuetoBinaryData(0x01, 1, True, parameter_dict[0x01])
        self.conditionalAppend(whitelist, 0x01, self.payload_format_indicator)

        # self.message_expiry_interval = self.toBinaryData(0x02, 4, True)
        self.message_expiry_interval = self.toBinaryData(0x02, 4, True, parameter_dict[0x02])
        self.conditionalAppend(whitelist, 0x02, self.message_expiry_interval)

        # self.content_type_length = random.randint(0, 30)
        self.content_type_length = len(parameter_dict[0x03])
        # self.content_type = self.toEncodedString(0x03, self.content_type_length)
        self.content_type = self.toEncodedString(0x03, self.content_type_length, parameter_dict[0x03])
        self.conditionalAppend(whitelist, 0x03, self.content_type)

        # self.response_topic_length = random.randint(0, 30)
        self.response_topic_length = len(parameter_dict[0x08])
        # self.response_topic = self.toEncodedString(0x08, self.response_topic_length)
        self.response_topic = self.toEncodedString(0x08, self.response_topic_length, parameter_dict[0x08])
        self.conditionalAppend(whitelist, 0x08, self.response_topic)

        # self.correlation_data_length = random.randint(0, 30)
        self.correlation_data_length = len(parameter_dict[0x09])
        # self.correlation_data = self.toBinaryData(0x09, self.correlation_data_length)
        self.correlation_data = self.toBinaryData(0x09, self.correlation_data_length, parameter_dict[0x09])
        self.conditionalAppend(whitelist, 0x09, self.correlation_data)

        # self.subscription_identifier_value = random.randint(0, 268435455)
        self.subscription_identifier_value = parameter_dict[0x0b]
        self.subscription_identifier = "0b" + self.toVariableByte("%x" % self.subscription_identifier_value)
        self.conditionalAppend(whitelist, 0x0b, self.subscription_identifier)

        # self.session_expiry_interval = self.toBinaryData(0x11, 4, True)
        self.session_expiry_interval = self.toBinaryData(0x11, 4, True, parameter_dict[0x11])
        self.conditionalAppend(whitelist, 0x11, self.session_expiry_interval)

        # self.assigned_client_identifier_length = random.randint(0, 30)
        self.assigned_client_identifier_length = len(parameter_dict[0x12])
        # self.assigned_client_identifier = self.toEncodedString(0x12, self.assigned_client_identifier_length)
        self.assigned_client_identifier = self.toEncodedString(0x12, self.assigned_client_identifier_length, parameter_dict[0x12])
        self.conditionalAppend(whitelist, 0x12, self.assigned_client_identifier)

        # self.server_keepalive = self.toBinaryData(0x13, 2, True)
        self.server_keepalive = self.toBinaryData(0x13, 2, True, parameter_dict[0x13])
        self.conditionalAppend(whitelist, 0x13, self.server_keepalive)

        # self.authentication_method_len = random.randint(0, 30)
        self.authentication_method_len = len(parameter_dict[0x15])
        # self.authentication_method = self.toEncodedString(0x15, self.authentication_method_len)
        self.authentication_method = self.toEncodedString(0x15, self.authentication_method_len, parameter_dict[0x15])
        self.conditionalAppend(whitelist, 0x15, self.authentication_method)

        # self.authentication_data_len = random.randint(0, 30)
        self.authentication_data_len = len(parameter_dict[0x16])
        # self.authentication_data = self.toEncodedString(0x16, self.authentication_data_len)
        self.authentication_data = self.toEncodedString(0x16, self.authentication_data_len, parameter_dict[0x16])
        self.conditionalAppend(whitelist, 0x16, self.authentication_data)

        # self.request_problem_information = self.toBinaryData(0x17, 1, True, 1)
        self.request_problem_information = self.fromValuetoBinaryData(0x17, 1, True, parameter_dict[0x17])
        self.conditionalAppend(whitelist, 0x17, self.request_problem_information)

        # self.will_delay_interval = self.toBinaryData(0x18, 4, True)
        self.will_delay_interval = self.fromValuetoBinaryData(0x18, 4, True, parameter_dict[0x18])
        self.conditionalAppend(whitelist, 0x18, self.will_delay_interval)

        # self.request_response_information = self.toBinaryData(0x19, 1, True, 1)
        self.request_response_information = self.fromValuetoBinaryData(0x19, 1, True, parameter_dict[0x19])
        self.conditionalAppend(whitelist, 0x19, self.request_response_information)

        # self.response_information_length = random.randint(1, 30)
        self.response_information_length = len(parameter_dict[0x1a])
        # self.response_information = self.toEncodedString(0x1a, self.response_information_length)
        self.response_information = self.toEncodedString(0x1a, self.response_information_length, parameter_dict[0x1a])
        self.conditionalAppend(whitelist, 0x1a, self.response_information)

        # self.server_reference_length = random.randint(1, 30)
        self.server_reference_length = len(parameter_dict[0x1c])
        # self.server_reference = self.toEncodedString(0x1c, self.server_reference_length)
        self.server_reference = self.toEncodedString(0x1c, self.server_reference_length, parameter_dict[0x1c])
        self.conditionalAppend(whitelist, 0x1c, self.server_reference)

        # self.reason_string_length = random.randint(1, 30)
        self.reason_string_length = len(parameter_dict[0x1f])
        # self.reason_string = self.toEncodedString(0x1f, self.reason_string_length)
        self.reason_string = self.toEncodedString(0x1f, self.reason_string_length, parameter_dict[0x1f])
        self.conditionalAppend(whitelist, 0x1f, self.reason_string)

        # self.receive_maximum = self.toBinaryData(0x21, 2, True, 8, 1)
        self.receive_maximum = self.fromValuetoBinaryData(0x21, 2, True, parameter_dict[0x21])
        self.conditionalAppend(whitelist, 0x21, self.receive_maximum)

        # self.topic_alias_maximum = self.toBinaryData(0x22, 2, True)
        self.topic_alias_maximum = self.fromValuetoBinaryData(0x22, 2, True, parameter_dict[0x22])
        self.conditionalAppend(whitelist, 0x22, self.topic_alias_maximum)

        # self.topic_alias = self.toBinaryData(0x23, 2, True)
        self.topic_alias = self.fromValuetoBinaryData(0x23, 2, True, parameter_dict[0x23])
        self.conditionalAppend(whitelist, 0x23, self.topic_alias)

        # self.maximum_qos = self.toBinaryData(0x24, 1, True, 1)
        self.maximum_qos = self.fromValuetoBinaryData(0x24, 1, True, parameter_dict[0x24])
        self.conditionalAppend(whitelist, 0x24, self.maximum_qos)

        # self.retain_available = self.toBinaryData(0x25, 1, True, 1)
        self.retain_available = self.fromValuetoBinaryData(0x25, 1, True, parameter_dict[0x25])
        self.conditionalAppend(whitelist, 0x25, self.retain_available)

        if isinstance(parameter_dict[0x26], dict):
            # self.user_property_name_length = random.randint(1, 30)
            self.user_property_name_length = len(parameter_dict[0x26].items()[0])
            # self.user_property_value_length = random.randint(1, 30)
            self.user_property_value_length = len(parameter_dict[0x26].items()[1])
            # self.user_property = self.toEncodedStringPair(0x26, self.user_property_name_length, self.user_property_value_length)
            self.user_property = self.toEncode_String_Pair_with_Value(0x26, self.user_property_name_length, parameter_dict[0x26].items()[0], self.user_property_value_length, parameter_dict[0x26].items()[1])
        else:
            self.user_property_length = len(parameter_dict[0x26])
            self.user_property = self.toEncodedString(0x26, self.user_property_length, parameter_dict[0x26])
        self.conditionalAppend(whitelist, 0x26, self.user_property)

        # self.maximum_packet_size = self.toBinaryData(0x27, 4, True, 8, 1)
        self.maximum_packet_size = self.fromValuetoBinaryData(0x27, 4, True, parameter_dict[0x27])
        self.conditionalAppend(whitelist, 0x27, self.maximum_packet_size)

        # self.wildcard_subscription_available = self.toBinaryData(0x28, 1, True, 1)
        self.wildcard_subscription_available = self.fromValuetoBinaryData(0x28, 1, True, parameter_dict[0x28])
        self.conditionalAppend(whitelist, 0x28, self.wildcard_subscription_available)

        # self.subscription_identifiers_available = self.toBinaryData(0x29, 1, True, 1)
        self.subscription_identifiers_available = self.fromValuetoBinaryData(0x29, 1, True, parameter_dict[0x29])
        self.conditionalAppend(whitelist, 0x29, self.subscription_identifiers_available)

        # self.shared_subscription_available = self.toBinaryData(0x2a, 1, True, 1)
        self.shared_subscription_available = self.fromValuetoBinaryData(0x2a, 1, True, parameter_dict[0x2a])
        self.conditionalAppend(whitelist, 0x2a, self.shared_subscription_available)

        self.prependPayloadLength()
