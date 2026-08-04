from mqtt_coder.packet import Packet
import random


def constraint_declared_property_length(packet_parameters, parameter_name="Property_Length"):
    context = packet_parameters.get("__constraint_mutation__", {})
    constraint = context.get("constraint", {}) if isinstance(context, dict) else {}
    if isinstance(constraint, dict) and constraint.get("ParameterName") == parameter_name:
        return packet_parameters.get(parameter_name, context.get("declared_length"))
    return None

class Properties(Packet):

    def conditionalAppend(self, whitelist, code, packet):
        if whitelist is None or code in whitelist:
            if self.generate_mode == 'state_fuzz':
                self.payload.append(packet)
            else:
                self.appendPayloadRandomly(packet)

    def __init__(self, whitelist = None, parameter_dict = None, generate_mode = None,
                 declared_length = None):
        super().__init__()
        self.generate_mode = generate_mode
        # if parameter_dict is not None:
        #     self.match_property_code(parameter_dict)
        
        # self.payload_format_indicator = self.toBinaryData(0x01, 1, True)
        if generate_mode == "state_fuzz":
            if "Payload_Format_Indicator" in parameter_dict:
                if parameter_dict["Payload_Format_Indicator"] == "gen_by_generator":
                    self.payload_format_indicator = self.toBinaryData(0x01, 1, True)
                    self.conditionalAppend(whitelist, 0x01, self.payload_format_indicator)
                else:
                    self.payload_format_indicator = self.fromValuetoBinaryData(0x01, 1, True, parameter_dict["Payload_Format_Indicator"])
                    self.conditionalAppend(whitelist, 0x01, self.payload_format_indicator)

            # self.message_expiry_interval = self.toBinaryData(0x02, 4, True)
            if "Message_Expiry_Interval" in parameter_dict:
                if parameter_dict["Message_Expiry_Interval"] == "gen_by_generator":
                    self.message_expiry_interval = self.toBinaryData(0x02, 4, True)
                    self.conditionalAppend(whitelist, 0x02, self.message_expiry_interval)
                else:
                    self.message_expiry_interval = self.fromValuetoBinaryData(0x02, 4, True, parameter_dict["Message_Expiry_Interval"])
                    self.conditionalAppend(whitelist, 0x02, self.message_expiry_interval)
            # self.message_expiry_interval = self.toBinaryData(0x02, 4, True, parameter_dict["Message_Expiry_Interval"])
            # self.conditionalAppend(whitelist, 0x02, self.message_expiry_interval)

            # self.content_type_length = random.randint(0, 30)
            if "Content_Type" in parameter_dict:
                if parameter_dict["Content_Type"] == "gen_by_generator":
                    self.content_type_length = random.randint(0, 30)
                    self.content_type = self.toEncodedString(0x03, self.content_type_length)
                    self.conditionalAppend(whitelist, 0x03, self.content_type)
                else:
                    self.content_type_length = len(parameter_dict["Content_Type"])
                    self.content_type = self.toEncodedString(0x03, self.content_type_length, parameter_dict["Content_Type"])
                    self.conditionalAppend(whitelist, 0x03, self.content_type)
            # self.content_type_length = len(parameter_dict["Content_Type"])
            # # self.content_type = self.toEncodedString(0x03, self.content_type_length)
            # self.content_type = self.toEncodedString(0x03, self.content_type_length, parameter_dict["Content_Type"])
            # self.conditionalAppend(whitelist, 0x03, self.content_type)

            # self.response_topic_length = random.randint(0, 30)
            if "Response_Topic" in parameter_dict:
                if parameter_dict["Response_Topic"] == "gen_by_generator":
                    self.response_topic_length = random.randint(0, 30)
                    self.response_topic = self.toEncodedString(0x08, self.response_topic_length)
                    self.conditionalAppend(whitelist, 0x08, self.response_topic)
                else:
                    self.response_topic_length = len(parameter_dict["Response_Topic"])
                    self.response_topic = self.toEncodedString(0x08, self.response_topic_length, parameter_dict["Response_Topic"])
                    self.conditionalAppend(whitelist, 0x08, self.response_topic)
            # self.response_topic_length = len(parameter_dict["Response_Topic"])
            # # self.response_topic = self.toEncodedString(0x08, self.response_topic_length)
            # self.response_topic = self.toEncodedString(0x08, self.response_topic_length, parameter_dict["Response_Topic"])
            # self.conditionalAppend(whitelist, 0x08, self.response_topic)

            # self.correlation_data_length = random.randint(0, 30)
            if "Correlation_Data" in parameter_dict:
                if parameter_dict["Correlation_Data"] == "gen_by_generator":
                    self.correlation_data_length = random.randint(0, 30)
                    self.correlation_data = self.toBinaryData(0x09, self.correlation_data_length)
                    self.conditionalAppend(whitelist, 0x09, self.correlation_data)
                else:
                    self.correlation_data_length = len(parameter_dict["Correlation_Data"])
                    self.correlation_data = self.fromValuetoBinaryData(0x09, self.correlation_data_length, False, parameter_dict["Correlation_Data"])
                    self.conditionalAppend(whitelist, 0x09, self.correlation_data)
            # self.correlation_data_length = len(parameter_dict["Correlation_Data"])
            # # self.correlation_data = self.toBinaryData(0x09, self.correlation_data_length)
            # self.correlation_data = self.toBinaryData(0x09, self.correlation_data_length, parameter_dict["Correlation_Data"])
            # self.conditionalAppend(whitelist, 0x09, self.correlation_data)

            # self.subscription_identifier_value = random.randint(0, 268435455)
            if "Subscription_Identifier" in parameter_dict:
                if parameter_dict["Subscription_Identifier"] == "gen_by_generator":
                    self.subscription_identifier_value = random.randint(0, 268435455)
                    self.subscription_identifier = "0b" + self.toVariableByte("%x" % self.subscription_identifier_value)
                    self.conditionalAppend(whitelist, 0x0b, self.subscription_identifier)
                else:
                    self.subscription_identifier_value = parameter_dict["Subscription_Identifier"]
                    self.subscription_identifier = "0b" + self.toVariableByte("%x" % self.subscription_identifier_value)
                    self.conditionalAppend(whitelist, 0x0b, self.subscription_identifier)
            # self.subscription_identifier_value = parameter_dict["Subscription_Identifier"]
            # self.subscription_identifier = "0b" + self.toVariableByte("%x" % self.subscription_identifier_value)
            # self.conditionalAppend(whitelist, 0x0b, self.subscription_identifier)

            # self.session_expiry_interval = self.toBinaryData(0x11, 4, True)
            if "Session_Expiry_Interval" in parameter_dict:
                if parameter_dict["Session_Expiry_Interval"] == "gen_by_generator":
                    self.session_expiry_interval = self.toBinaryData(0x11, 4, True)
                    self.conditionalAppend(whitelist, 0x11, self.session_expiry_interval)
                else:
                    self.session_expiry_interval = self.fromValuetoBinaryData(0x11, 4, True, parameter_dict["Session_Expiry_Interval"])
                    self.conditionalAppend(whitelist, 0x11, self.session_expiry_interval)
            # self.session_expiry_interval = self.toBinaryData(0x11, 4, True, parameter_dict["Session_Expiry_Interval"])
            # self.conditionalAppend(whitelist, 0x11, self.session_expiry_interval)

            # self.assigned_client_identifier_length = random.randint(0, 30)
            if "Assigned_Client_Identifier" in parameter_dict:
                if parameter_dict["Assigned_Client_Identifier"] == "gen_by_generator":
                    self.assigned_client_identifier_length = random.randint(0, 30)
                    self.assigned_client_identifier = self.toEncodedString(0x12, self.assigned_client_identifier_length)
                    self.conditionalAppend(whitelist, 0x12, self.assigned_client_identifier)
                else:
                    self.assigned_client_identifier_length = len(parameter_dict["Assigned_Client_Identifier"])
                    self.assigned_client_identifier = self.toEncodedString(0x12, self.assigned_client_identifier_length, parameter_dict["Assigned_Client_Identifier"])
                    self.conditionalAppend(whitelist, 0x12, self.assigned_client_identifier)
            # self.assigned_client_identifier_length = len(parameter_dict["Assigned_Client_Identifier"])
            # # self.assigned_client_identifier = self.toEncodedString(0x12, self.assigned_client_identifier_length)
            # self.assigned_client_identifier = self.toEncodedString(0x12, self.assigned_client_identifier_length, parameter_dict["Assigned_Client_Identifier"])
            # self.conditionalAppend(whitelist, 0x12, self.assigned_client_identifier)

            # self.server_keepalive = self.toBinaryData(0x13, 2, True)
            if "Server_Keep_Alive" in parameter_dict:
                if parameter_dict["Server_Keep_Alive"] == "gen_by_generator":
                    self.server_keepalive = self.toBinaryData(0x13, 2, True)
                    self.conditionalAppend(whitelist, 0x13, self.server_keepalive)
                else:
                    self.server_keepalive = self.toBinaryData(0x13, 2, True, parameter_dict["Server_Keep_Alive"])
                    self.conditionalAppend(whitelist, 0x13, self.server_keepalive)
            # self.server_keepalive = self.toBinaryData(0x13, 2, True, parameter_dict["Server_Keep_Alive"])
            # self.conditionalAppend(whitelist, 0x13, self.server_keepalive)

            # self.authentication_method_len = random.randint(0, 30)
            if "Authentication_Method" in parameter_dict:
                if parameter_dict["Authentication_Method"] == "gen_by_generator":
                    self.authentication_method_len = random.randint(0, 30)
                    self.authentication_method = self.toEncodedString(0x15, self.authentication_method_len)
                    self.conditionalAppend(whitelist, 0x15, self.authentication_method)
                else:
                    self.authentication_method_len = len(parameter_dict["Authentication_Method"])
                    self.authentication_method = self.toEncodedString(0x15, self.authentication_method_len, parameter_dict["Authentication_Method"])
                    self.conditionalAppend(whitelist, 0x15, self.authentication_method)
            # self.authentication_method_len = len(parameter_dict["Authentication_Method"])
            # # self.authentication_method = self.toEncodedString(0x15, self.authentication_method_len)
            # self.authentication_method = self.toEncodedString(0x15, self.authentication_method_len, parameter_dict["Authentication_Method"])
            # self.conditionalAppend(whitelist, 0x15, self.authentication_method)

            # self.authentication_data_len = random.randint(0, 30)
            if "Authentication_Data" in parameter_dict:
                if parameter_dict["Authentication_Data"] == "gen_by_generator":
                    self.authentication_data_len = random.randint(0, 30)
                    self.authentication_data = self.toEncodedString(0x16, self.authentication_data_len)
                    self.conditionalAppend(whitelist, 0x16, self.authentication_data)
                else:
                    self.authentication_data_len = len(parameter_dict["Authentication_Data"])
                    self.authentication_data = self.toEncodedString(0x16, self.authentication_data_len, parameter_dict["Authentication_Data"])
                    self.conditionalAppend(whitelist, 0x16, self.authentication_data)
            # self.authentication_data_len = len(parameter_dict["Authentication_Data"])
            # # self.authentication_data = self.toEncodedString(0x16, self.authentication_data_len)
            # self.authentication_data = self.toEncodedString(0x16, self.authentication_data_len, parameter_dict["Authentication_Data"])
            # self.conditionalAppend(whitelist, 0x16, self.authentication_data)

            # self.request_problem_information = self.toBinaryData(0x17, 1, True, 1)
            if "Request_Problem_Information" in parameter_dict:
                if parameter_dict["Request_Problem_Information"] == "gen_by_generator":
                    self.request_problem_information = self.toBinaryData(0x17, 1, True, 1)
                    self.conditionalAppend(whitelist, 0x17, self.request_problem_information)
                else:
                    self.request_problem_information = self.fromValuetoBinaryData(0x17, 1, True, parameter_dict["Request_Problem_Information"])
                    self.conditionalAppend(whitelist, 0x17, self.request_problem_information)
            # self.request_problem_information = self.fromValuetoBinaryData(0x17, 1, True, parameter_dict["Request_Problem_Information"])
            # self.conditionalAppend(whitelist, 0x17, self.request_problem_information)

            # self.will_delay_interval = self.toBinaryData(0x18, 4, True)
            if "Will_Delay_Interval" in parameter_dict:
                if parameter_dict["Will_Delay_Interval"] == "gen_by_generator":
                    self.will_delay_interval = self.toBinaryData(0x18, 4, True)
                    self.conditionalAppend(whitelist, 0x18, self.will_delay_interval)
                else:
                    self.will_delay_interval = self.fromValuetoBinaryData(0x18, 4, True, parameter_dict["Will_Delay_Interval"])
                    self.conditionalAppend(whitelist, 0x18, self.will_delay_interval)
            # self.will_delay_interval = self.fromValuetoBinaryData(0x18, 4, True, parameter_dict["Will_Delay_Interval"])
            # self.conditionalAppend(whitelist, 0x18, self.will_delay_interval)

            # self.request_response_information = self.toBinaryData(0x19, 1, True, 1)
            if "Request_Response_Information" in parameter_dict:
                if parameter_dict["Request_Response_Information"] == "gen_by_generator":
                    self.request_response_information = self.toBinaryData(0x19, 1, True, 1)
                    self.conditionalAppend(whitelist, 0x19, self.request_response_information)
                else:
                    self.request_response_information = self.fromValuetoBinaryData(0x19, 1, True, parameter_dict["Request_Response_Information"])
                    self.conditionalAppend(whitelist, 0x19, self.request_response_information)
            # self.request_response_information = self.fromValuetoBinaryData(0x19, 1, True, parameter_dict["Request_Response_Information"])
            # self.conditionalAppend(whitelist, 0x19, self.request_response_information)

            # self.response_information_length = random.randint(1, 30)
            if "Response_Information" in parameter_dict:
                if parameter_dict["Response_Information"] == "gen_by_generator":
                    self.response_information_length = random.randint(1, 30)
                    self.response_information = self.toEncodedString(0x1a, self.response_information_length)
                    self.conditionalAppend(whitelist, 0x1a, self.response_information)
                else:
                    self.response_information_length = len(parameter_dict["Response_Information"])
                    self.response_information = self.toEncodedString(0x1a, self.response_information_length, parameter_dict["Response_Information"])
                    self.conditionalAppend(whitelist, 0x1a, self.response_information)
            # self.response_information_length = len(parameter_dict["Response_Information"])
            # # self.response_information = self.toEncodedString(0x1a, self.response_information_length)
            # self.response_information = self.toEncodedString(0x1a, self.response_information_length, parameter_dict["Response_Information"])
            # self.conditionalAppend(whitelist, 0x1a, self.response_information)

            # self.server_reference_length = random.randint(1, 30)
            if "Server_Reference" in parameter_dict:
                if parameter_dict["Server_Reference"] == "gen_by_generator":
                    self.server_reference_length = random.randint(1, 30)
                    self.server_reference = self.toEncodedString(0x1c, self.server_reference_length)
                    self.conditionalAppend(whitelist, 0x1c, self.server_reference)
                else:
                    self.server_reference_length = len(parameter_dict["Server_Reference"])
                    self.server_reference = self.toEncodedString(0x1c, self.server_reference_length, parameter_dict["Server_Reference"])
                    self.conditionalAppend(whitelist, 0x1c, self.server_reference)
            # self.server_reference_length = len(parameter_dict["Server_Reference"])
            # # self.server_reference = self.toEncodedString(0x1c, self.server_reference_length)
            # self.server_reference = self.toEncodedString(0x1c, self.server_reference_length, parameter_dict["Server_Reference"])
            # self.conditionalAppend(whitelist, 0x1c, self.server_reference)

            # self.reason_string_length = random.randint(1, 30)
            if "Reason_String" in parameter_dict:
                if parameter_dict["Reason_String"] == "gen_by_generator":
                    self.reason_string_length = random.randint(1, 30)
                    self.reason_string = self.toEncodedString(0x1f, self.reason_string_length)
                    self.conditionalAppend(whitelist, 0x1f, self.reason_string)
                else:
                    self.reason_string_length = len(parameter_dict["Reason_String"])
                    self.reason_string = self.toEncodedString(0x1f, self.reason_string_length, parameter_dict["Reason_String"])
                    self.conditionalAppend(whitelist, 0x1f, self.reason_string)
            # self.reason_string_length = len(parameter_dict["Reason_String"])
            # # self.reason_string = self.toEncodedString(0x1f, self.reason_string_length)
            # self.reason_string = self.toEncodedString(0x1f, self.reason_string_length, parameter_dict["Reason_String"])
            # self.conditionalAppend(whitelist, 0x1f, self.reason_string)

            # self.receive_maximum = self.toBinaryData(0x21, 2, True, 8, 1)
            if "Receive_Maximum" in parameter_dict:
                if parameter_dict["Receive_Maximum"] == "gen_by_generator":
                    self.receive_maximum = self.toBinaryData(0x21, 2, True, 8, 1)
                    self.conditionalAppend(whitelist, 0x21, self.receive_maximum)
                else:
                    self.receive_maximum = self.fromValuetoBinaryData(0x21, 2, True, parameter_dict["Receive_Maximum"])
                    self.conditionalAppend(whitelist, 0x21, self.receive_maximum)
            # self.receive_maximum = self.fromValuetoBinaryData(0x21, 2, True, parameter_dict["Receive_Maximum"])
            # self.conditionalAppend(whitelist, 0x21, self.receive_maximum)

            # self.topic_alias_maximum = self.toBinaryData(0x22, 2, True)
            if "Topic_Alias_Maximum" in parameter_dict:
                if parameter_dict["Topic_Alias_Maximum"] == "gen_by_generator":
                    self.topic_alias_maximum = self.toBinaryData(0x22, 2, True)
                    self.conditionalAppend(whitelist, 0x22, self.topic_alias_maximum)
                else:
                    self.topic_alias_maximum = self.fromValuetoBinaryData(0x22, 2, True, parameter_dict["Topic_Alias_Maximum"])
                    self.conditionalAppend(whitelist, 0x22, self.topic_alias_maximum)
            # self.topic_alias_maximum = self.fromValuetoBinaryData(0x22, 2, True, parameter_dict["Topic_Alias_Maximum"])
            # self.conditionalAppend(whitelist, 0x22, self.topic_alias_maximum)

            # self.topic_alias = self.toBinaryData(0x23, 2, True)
            if "Topic_Alias" in parameter_dict:
                if parameter_dict["Topic_Alias"] == "gen_by_generator":
                    self.topic_alias = self.toBinaryData(0x23, 2, True)
                    self.conditionalAppend(whitelist, 0x23, self.topic_alias)
                else:
                    self.topic_alias = self.fromValuetoBinaryData(0x23, 2, True, parameter_dict["Topic_Alias"])
                    self.conditionalAppend(whitelist, 0x23, self.topic_alias)
            # self.topic_alias = self.fromValuetoBinaryData(0x23, 2, True, parameter_dict["Topic_Alias"])
            # self.conditionalAppend(whitelist, 0x23, self.topic_alias)

            # self.maximum_qos = self.toBinaryData(0x24, 1, True, 1)
            if "Maximum_QoS" in parameter_dict:
                if parameter_dict["Maximum_QoS"] == "gen_by_generator":
                    self.maximum_qos = self.toBinaryData(0x24, 1, True, 1)
                    self.conditionalAppend(whitelist, 0x24, self.maximum_qos)
                else:
                    self.maximum_qos = self.fromValuetoBinaryData(0x24, 1, True, parameter_dict["Maximum_QoS"])
                    self.conditionalAppend(whitelist, 0x24, self.maximum_qos)
            # self.maximum_qos = self.fromValuetoBinaryData(0x24, 1, True, parameter_dict["Maximum_QoS"])
            # self.conditionalAppend(whitelist, 0x24, self.maximum_qos)

            # self.retain_available = self.toBinaryData(0x25, 1, True, 1)
            if "Retain_Available" in parameter_dict:
                if parameter_dict["Retain_Available"] == "gen_by_generator":
                    self.retain_available = self.toBinaryData(0x25, 1, True, 1)
                    self.conditionalAppend(whitelist, 0x25, self.retain_available)
                else:
                    self.retain_available = self.fromValuetoBinaryData(0x25, 1, True, parameter_dict["Retain_Available"])
                    self.conditionalAppend(whitelist, 0x25, self.retain_available)
            # self.retain_available = self.fromValuetoBinaryData(0x25, 1, True, parameter_dict["Retain_Available"])
            # self.conditionalAppend(whitelist, 0x25, self.retain_available)

            if "User_Property" in parameter_dict and parameter_dict["User_Property"] is not None:
                if parameter_dict["User_Property"] == "gen_by_generator":
                    self.user_property_name_length = random.randint(1, 30)
                    self.user_property_value_length = random.randint(1, 30)
                    self.user_property = self.toEncodedStringPair(0x26, self.user_property_name_length,
                                                                  self.user_property_value_length)
                    self.conditionalAppend(whitelist, 0x26, self.user_property)
                else:
                    if isinstance(parameter_dict["User_Property"], dict):
                        # self.user_property_name_length = random.randint(1, 30)
                        self.user_property_name_length = len(list(parameter_dict["User_Property"].keys())[0])
                        # self.user_property_value_length = random.randint(1, 30)
                        self.user_property_value_length = len(list(parameter_dict["User_Property"].values())[0])
                        # self.user_property = self.toEncodedStringPair(0x26, self.user_property_name_length, self.user_property_value_length)
                        self.user_property = self.toEncode_String_Pair_with_Value(0x26, self.user_property_name_length, list(parameter_dict["User_Property"].keys())[0], self.user_property_value_length, list(parameter_dict["User_Property"].values())[0])
                    else:
                        self.user_property_length = len(parameter_dict["User_Property"])
                        self.user_property = self.toEncodedString(0x26, self.user_property_length, parameter_dict["User_Property"])
                    self.conditionalAppend(whitelist, 0x26, self.user_property)

            # self.maximum_packet_size = self.toBinaryData(0x27, 4, True, 8, 1)
            if "Maximum_Packet_Size" in parameter_dict:
                if parameter_dict["Maximum_Packet_Size"] == "gen_by_generator":
                    self.maximum_packet_size = self.toBinaryData(0x27, 4, True, 8, 1)
                    self.conditionalAppend(whitelist, 0x27, self.maximum_packet_size)
                else:
                    self.maximum_packet_size = self.fromValuetoBinaryData(0x27, 4, True, parameter_dict["Maximum_Packet_Size"])
                    self.conditionalAppend(whitelist, 0x27, self.maximum_packet_size)
            # self.maximum_packet_size = self.fromValuetoBinaryData(0x27, 4, True, parameter_dict["Maximum_Packet_Size"])
            # self.conditionalAppend(whitelist, 0x27, self.maximum_packet_size)

            # self.wildcard_subscription_available = self.toBinaryData(0x28, 1, True, 1)
            if "Wildcard_Subscription_Available" in parameter_dict:
                if parameter_dict["Wildcard_Subscription_Available"] == "gen_by_generator":
                    self.wildcard_subscription_available = self.toBinaryData(0x28, 1, True, 1)
                    self.conditionalAppend(whitelist, 0x28, self.wildcard_subscription_available)
                else:
                    self.wildcard_subscription_available = self.fromValuetoBinaryData(0x28, 1, True, parameter_dict["Wildcard_Subscription_Available"])
                    self.conditionalAppend(whitelist, 0x28, self.wildcard_subscription_available)
            # self.wildcard_subscription_available = self.fromValuetoBinaryData(0x28, 1, True, parameter_dict["Wildcard_Subscription_Available"])
            # self.conditionalAppend(whitelist, 0x28, self.wildcard_subscription_available)

            # self.subscription_identifiers_available = self.toBinaryData(0x29, 1, True, 1)
            if "Subscription_Identifier_Available" in parameter_dict:
                if parameter_dict["Subscription_Identifier_Available"] == "gen_by_generator":
                    self.subscription_identifiers_available = self.toBinaryData(0x29, 1, True, 1)
                    self.conditionalAppend(whitelist, 0x29, self.subscription_identifiers_available)
                else:
                    self.subscription_identifiers_available = self.fromValuetoBinaryData(0x29, 1, True, parameter_dict["Subscription_Identifier_Available"])
                    self.conditionalAppend(whitelist, 0x29, self.subscription_identifiers_available)

            # self.shared_subscription_available = self.toBinaryData(0x2a, 1, True, 1)
            if "Shared_Subscription_Available" in parameter_dict:
                if parameter_dict["Shared_Subscription_Available"] == "gen_by_generator":
                    self.shared_subscription_available = self.toBinaryData(0x2a, 1, True, 1)
                    self.conditionalAppend(whitelist, 0x2a, self.shared_subscription_available)
                else:
                    self.shared_subscription_available = self.fromValuetoBinaryData(0x2a, 1, True, parameter_dict["Shared_Subscription_Available"])
                    self.conditionalAppend(whitelist, 0x2a, self.shared_subscription_available)
        else:
            self.payload_format_indicator = self.toBinaryData(0x01, 1, True)
            self.conditionalAppend(whitelist, 0x01, self.payload_format_indicator)

            self.message_expiry_interval = self.toBinaryData(0x02, 4, True)
            self.conditionalAppend(whitelist, 0x02, self.message_expiry_interval)

            self.content_type_length = random.randint(0, 30)
            self.content_type = self.toEncodedString(0x03, self.content_type_length)
            self.conditionalAppend(whitelist, 0x03, self.content_type)

            self.response_topic_length = random.randint(0, 30)
            self.response_topic = self.toEncodedString(0x08, self.response_topic_length)
            self.conditionalAppend(whitelist, 0x08, self.response_topic)

            self.correlation_data_length = random.randint(0, 30)
            self.correlation_data = self.toBinaryData(0x09, self.correlation_data_length)
            self.conditionalAppend(whitelist, 0x09, self.correlation_data)

            self.subscription_identifier_value = random.randint(0, 268435455)
            self.subscription_identifier = "0b" + self.toVariableByte("%x" % self.subscription_identifier_value)
            self.conditionalAppend(whitelist, 0x0b, self.subscription_identifier)

            self.session_expiry_interval = self.toBinaryData(0x11, 4, True)
            self.conditionalAppend(whitelist, 0x11, self.session_expiry_interval)

            self.assigned_client_identifier_length = random.randint(0, 30)
            self.assigned_client_identifier = self.toEncodedString(0x12, self.assigned_client_identifier_length)
            self.conditionalAppend(whitelist, 0x12, self.assigned_client_identifier)

            self.server_keepalive = self.toBinaryData(0x13, 2, True)
            self.conditionalAppend(whitelist, 0x13, self.server_keepalive)

            self.authentication_method_len = random.randint(0, 30)
            self.authentication_method = self.toEncodedString(0x15, self.authentication_method_len)
            self.conditionalAppend(whitelist, 0x15, self.authentication_method)

            self.authentication_data_len = random.randint(0, 30)
            self.authentication_data = self.toEncodedString(0x16, self.authentication_data_len)
            self.conditionalAppend(whitelist, 0x16, self.authentication_data)

            self.request_problem_information = self.toBinaryData(0x17, 1, True, 1)
            self.conditionalAppend(whitelist, 0x17, self.request_problem_information)

            self.will_delay_interval = self.toBinaryData(0x18, 4, True)
            self.conditionalAppend(whitelist, 0x18, self.will_delay_interval)

            self.request_response_information = self.toBinaryData(0x19, 1, True, 1)
            self.conditionalAppend(whitelist, 0x19, self.request_response_information)

            self.response_information_length = random.randint(1, 30)
            self.response_information = self.toEncodedString(0x1a, self.response_information_length)
            self.conditionalAppend(whitelist, 0x1a, self.response_information)

            self.server_reference_length = random.randint(1, 30)
            self.server_reference = self.toEncodedString(0x1c, self.server_reference_length)
            self.conditionalAppend(whitelist, 0x1c, self.server_reference)

            self.reason_string_length = random.randint(1, 30)
            self.reason_string = self.toEncodedString(0x1f, self.reason_string_length)
            self.conditionalAppend(whitelist, 0x1f, self.reason_string)

            self.receive_maximum = self.toBinaryData(0x21, 2, True, 8, 1)
            self.conditionalAppend(whitelist, 0x21, self.receive_maximum)

            self.topic_alias_maximum = self.toBinaryData(0x22, 2, True)
            self.conditionalAppend(whitelist, 0x22, self.topic_alias_maximum)

            self.topic_alias = self.toBinaryData(0x23, 2, True)
            self.conditionalAppend(whitelist, 0x23, self.topic_alias)

            self.maximum_qos = self.toBinaryData(0x24, 1, True, 1)
            self.conditionalAppend(whitelist, 0x24, self.maximum_qos)

            self.retain_available = self.toBinaryData(0x25, 1, True, 1)
            self.conditionalAppend(whitelist, 0x25, self.retain_available)

            self.user_property_name_length = random.randint(1, 30)
            self.user_property_value_length = random.randint(1, 30)
            self.user_property = self.toEncodedStringPair(0x26, self.user_property_name_length,
                                                          self.user_property_value_length)
            self.conditionalAppend(whitelist, 0x26, self.user_property)

            self.maximum_packet_size = self.toBinaryData(0x27, 4, True, 8, 1)
            self.conditionalAppend(whitelist, 0x27, self.maximum_packet_size)

            self.wildcard_subscription_available = self.toBinaryData(0x28, 1, True, 1)
            self.conditionalAppend(whitelist, 0x28, self.wildcard_subscription_available)

            self.subscription_identifiers_available = self.toBinaryData(0x29, 1, True, 1)
            self.conditionalAppend(whitelist, 0x29, self.subscription_identifiers_available)

            self.shared_subscription_available = self.toBinaryData(0x2a, 1, True, 1)
            self.conditionalAppend(whitelist, 0x2a, self.shared_subscription_available)

        if declared_length is None:
            self.prependPayloadLength()
        else:
            self.payload.insert(0, self.toVariableByte("%x" % max(0, int(declared_length))))
