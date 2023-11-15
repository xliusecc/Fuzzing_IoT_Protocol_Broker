import json

# 指定要解析的JSON文件名
file_name = "../Specification_Extrator/MQTT_V5/Specification_Parsed_Structure.json"

parameter_checker = {
    "CONNECT": ["Reserved_Bits", "FixedHeader", "UsernameFlag", "PasswordFlag", "WillretainFlag", "WillFlag", "CleanStart", "Reserved", "ClientId", "WillTopic", "WillPayload", "Willqos", "Username", "Password", "Session_Expiry_Interval", "Receive_Maximum", "Maximum_Packet_Size", "Topic_Alias_Maximum", "Request_Response_Information", "Request_Problem_Information", "User_Property", "Authentication_Method", "Authentication_Data"],
    "PUBLISH": ["Reserved_Bits", "FixedHeader", "Msg", "Topic", "Qos", "Index", "Retain", "Dup", "Packet_Identifier", "Payload_Format_Indicator", "Message_Expiry_Interval", "Topic_Alias", "Response_Topic", "Correlation_Data", "User_Property", "Subscription_Identifier", "Content_Type"],
    "PUBREC": ["Reserved_Bits", "FixedHeader", "Packet_Identifier", "Reason_Code"],
    "PUBREL": ["Reserved_Bits", "FixedHeader", "Packet_Identifier", "Reason_Code"],
    "PUBCOMP": ["Reserved_Bits", "FixedHeader", "Packet_Identifier", "Reason_Code"],
    "PUBACK": ["Reserved_Bits", "FixedHeader", "Packet_Identifier", "Reason_Code"],
    "SUBACK": ["Reserved_Bits", "FixedHeader", "Packet_Identifier", "Reason_Code"],
    "UNSUBACK": ["Reserved_Bits", "FixedHeader", "Packet_Identifier", "Reason_Code"],
    "SUBSCRIBE": ["Reserved_Bits", "FixedHeader", "Topic", "Qos", "Index", "TopicNums", "NoLocal", "RetainAsPublished", "RetainHandling", "Packet_Identifier", "Subscription_Identifier", "User_Property"]
    "UNSUBSCRIBE": ["Reserved_Bits", "FixedHeader", "Topic", "Qos", "TopicNums", "Index", "Packet_Identifier", "User_Property"],
    "CONNACK": ["Reserved_Bits", "FixedHeader", "ReturnCode", "Acknowledgement_Flags", "Session_Expiry_Interval", "Receive_Maximum", "Maximum_Qos", "Retain_Available", "Maximum_Packet_Size", "Assigned_Client_Identifier", "Topic_Alias_Maximum", "User_Property", "Wildcard_Subscription_Available", "Subscription_Identifiers_Available", "Server_Keepalive", "Response_Information", "Server_Reference", "Authentication_Method", "Authentication_Data", "Session_Present"]
    "DISCONNECT": ["Reserved_Bits", "FixedHeader", "Reason_Code", "Session_Expiry_Interval", "Request_Problem_Information", "User_Property", "Server_Reference"],
    "AUTH": ["Reserved_Bits", "FixedHeader", "Reason_Code", "Authentication_Method", "Authentication_Data", "Reason_String", "User_Property"]
}

# 数据包的合规性相关约束

# {
#     "PUBLISH": [{"ParameterName": "", "Property": "", "Constrain": []}],
#     "SUBSCRIBE": [{"ParameterName": "", "Property": "", "Constrain": []}]
# }
Packet_Constraints = {

}

# 数据包发送与响应的序列和参数约束
# [
#     [
#         {
#             "Object": "",
#             "Action": "",
#             "Packetname":"",
#             "Parametername": "",
#             "Property": "",
#             "Constraint": ""
#
#         },
#         {}
#     ]
# ]
#
Packet_Parameter_Relation_Constraints = []

# 纯数据包顺序约束

# [
#     {
#         "Client": {
#             "PacketSequence": []
#         },
#         "Server": {
#             "Action": "",
#             "Packet": {
#                 "PacketName": ,
#                 "ParameterName": ,
#                 "Property": "",
#                 "Constraint": ""
#             }
#         }
#     }
# ]
Packet_Relation_Constraints = []

def check_parameter(packetname, parametername):
    if parametername in parameter_checker[packetname]:
        return True
    else:
        return False

def update_property_for_packet_constraints(specification_constraint):
    packetname = specification_constraint.pop("PacketName")
    if packetname in Packet_Constraints:
        Packet_Constraints[packetname].append(specification_constraint)
    else:
        Packet_Constraints.update(
            {packetname: [specification_constraint]}
        )

def update_property_for_packet_relation_constraint(specification_constraint, precondition_constraint=None):
    global break_flag
    if precondition_constraint is None:
        temp_relation = {}
        if "Object" in specification_constraint:
            obj_name = specification_constraint["Object"]
            temp_relation.update({
                obj_name: {
                    "PacketSequence": specification_constraint["PacketSequence"],
                    "Action": specification_constraint["Action"]
                }
            })
        else:
            # 转换结果没有显式指定操作对象
            temp_relation.update(
                {
                    "Client":{
                        "PacketSequence": specification_constraint["PacketSequence"],
                        "Action": specification_constraint["Action"]
                    }
                }
            )

        Packet_Relation_Constraints.append(temp_relation)

def update_property_for_packet_parameter_relation_constraint(specification_constraint, precondition_constraint=None):
    temp_sequence = []
    if precondition_constraint is None:
        action = specification_constraint["Action"]
        obj_name = specification_constraint["Object"]
        # 假设Speicification中同时包含有两个顺序序列
        if "PrePacket" in specification_constraint:
            prepacket = specification_constraint["PrePacket"]
            temp_sequence.append({
                "Action": action,
                "Object": obj_name
            }.update(prepacket))
        # TODO: 如果Action是服务端相关响应怎么办？



# 打开文件并解析JSON数据
with open(file_name, 'r') as file:
    data = json.load(file)

structure_failure_conversion = []
parameter_failure_conversion = []

for obj in data:
    ssp = obj["SSP"]
    # 检查"M"和"MN"的情况
    if ("M" in ssp) and (len(ssp["M"]) != 0):
        for M_Constraint in ssp["M"]:  #解析每一对具体的约束,这一层以下的所有解析结果都为同一个约束。
            break_flag = False
            # 检查Pre_Condition和Specification的关系
            try:
                Pre_Conditions = M_Constraint["Pre-Condition"]
            except KeyError:
                Pre_Conditions = []
            try:
                Specifications = M_Constraint["Specification"]
            except KeyError:
                Specifications = []

            # 过滤存在前置条件但没有具体约束的转换结果
            if (len(Pre_Conditions) > 0) and (len(Specifications) == 0):
                structure_failure_conversion.append(obj)
                continue

            # 解析无限制条件的约束
            if len(Pre_Conditions) == 0:
                for Specification_Constraint in Specifications:
                    if break_flag:
                        break
                    # 判断是序列相关还是参数相关
                    if "Object" in Specification_Constraint:
                        # 检查结构合规性
                        if "Action" not in Specification_Constraint:
                            structure_failure_conversion.append(obj)
                            break_flag = True
                        else:
                            # 分别解析数据包约束和参数约束
                            if "PacketSequence" in Specification_Constraint:
                                update_property_for_packet_relation_constraint(Specification_Constraint)
                            else:
                                if ("PrePacket" in Specification_Constraint) or \
                                    ("PostPacket" in Specification_Constraint) or \
                                    ("OperatingPacket" in Specification_Constraint):
                                    pass
                                else:
                                    structure_failure_conversion.append(obj)
                                    break_flag = True
                    elif ("PrePacket" in Specification_Constraint) or \
                                    ("PostPacket" in Specification_Constraint) or \
                                    ("OperatingPacket" in Specification_Constraint):
                        parameter_failure_conversion.append(obj)
                        break_flag = True
                    else:
                    # 先处理序列无关的参数约束
                        if check_parameter(Specification_Constraint["PacketName"],
                                           Specification_Constraint["ParameterName"]) is False: # 检查参数是否合规
                            parameter_failure_conversion.append(obj)
                            break_flag = True
                        else:
                            update_property_for_packet_constraints(Specification_Constraint)
                if break_flag:
                    # break_flag = False
                    continue
            # 解析有限制条件的参数和数据包约束
            else:
                pass


    if ("MN" in ssp) and (len(ssp["MN"]) != 0):
        MN_Constraint = ssp["MN"]
        # 检查Pre_Condition和Specification的关系

