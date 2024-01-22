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
    "SUBSCRIBE": ["Reserved_Bits", "FixedHeader", "Topic", "Qos", "Index", "TopicNums", "NoLocal", "RetainAsPublished", "RetainHandling", "Packet_Identifier", "Subscription_Identifier", "User_Property"],
    "UNSUBSCRIBE": ["Reserved_Bits", "FixedHeader", "Topic", "Qos", "TopicNums", "Index", "Packet_Identifier", "User_Property"],
    "CONNACK": ["Reserved_Bits", "FixedHeader", "ReturnCode", "Acknowledgement_Flags", "Session_Expiry_Interval", "Receive_Maximum", "Maximum_Qos", "Retain_Available", "Maximum_Packet_Size", "Assigned_Client_Identifier", "Topic_Alias_Maximum", "User_Property", "Wildcard_Subscription_Available", "Subscription_Identifiers_Available", "Server_Keepalive", "Response_Information", "Server_Reference", "Authentication_Method", "Authentication_Data", "Session_Present"],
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
error_parameter_conversion = []
error_sequence_conversion = []

parameter_conversion_result = []
sequence_conversion_result = []


def check_parameter(packetname, parametername):
    if parametername in parameter_checker[packetname]:
        return True
    else:
        return False


def check_parameter_structure(obj):
    required_keys = ["PacketName", "ParameterName", "Property", "Constrain"]
    optional_keys = ["RL"]

    keys = obj.keys()

    if set(keys) == set(required_keys) or set(keys) == set(required_keys + optional_keys):
        return True
    else:
        return False
    

def check_sequence_parameter_structure(obj):
    required_keys = ["PacketName", "ParameterName", "Property", "Constrain"]
    optional_keys = ["RL", "PacketIndex"]

    keys = obj.keys()

    difference_set = set(keys) - set(required_keys)

    if difference_set in set(optional_keys):
        return keys
    else:
        return False
    

def check_sequence_parameter_value(obj):
    keys = obj.keys()

    for key in keys:
        if key == "PacketInfo":
            if "PacketIndex" in obj[key]:
                if isinstance(obj[key]["PacketIndex"], int) is False:
                    return False
        elif key == "Object":
            if obj[key] not in ["Client", "Server"]:
                return False
        elif key == "Action":
            if obj[key] not in ["SendingPacket", "ReceivingPacket", "CCASP", "StopSending", "NewProcess"]:
                return False
        
    return True
    

def check_sequence_structure(obj):
    required_keys = ["Object", "PacketInfo", "Action"]
    optional_keys = ["RL"]

    keys = obj.keys()

    if set(keys) == set(required_keys) or set(keys) == set(required_keys + optional_keys):
        if check_sequence_parameter_structure(obj["PacketInfo"]):
            return True
        else:
            return False
    else:
        return False


def parser_for_parameter(obj):
    parser_obj = obj["Parameter"]
    for specs in parser_obj:
        specs_value = list(specs.values())    # 获取所有值的列表
        for spec in specs_value:    # 解析所有的值
            if (check_parameter_structure(spec) is False) or \
            (check_parameter(spec["PacketName"], spec["ParameterName"]) is False):
                error_parameter_conversion.append(obj)
                return -1
            else:
                parameter_conversion_result.append(spec)
                return obj


def parser_for_sequence(obj):
    parser_obj = obj["Sequence"]
    for spec in parser_obj:
        if check_sequence_structure(spec) is False or \
        check_sequence_parameter_value(spec) is False:
            error_sequence_conversion.append(obj)
            return -1
        else:
            sequence_conversion_result.append(spec)
            return obj


def start_parser():
    coversion_result_path = './Specification_Extrator/MQTT_V5/Specification_Parsed_Structure.json'
    with open(coversion_result_path, 'r') as file:
        data = json.load(file)

    for obj in data:
        if "Parameter" in obj:
            parser_for_parameter(obj)
        elif "Sequence" in obj:
            parser_for_sequence(obj)
    
    parameter_success_conversion = len(parameter_conversion_result)
    sequence_success_conversion = len(sequence_conversion_result)
    parameter_failure_conversion = len(error_parameter_conversion)
    sequence_failure_conversion = len(error_sequence_conversion)

    # 将成功与失败转换分别写入json文件
    with open('./Specification_Extrator/MQTT_V5/Parameter_Success_Conversion.json', 'w') as file:
        json.dump(parameter_conversion_result, file, indent=4)
    with open('./Specification_Extrator/MQTT_V5/Sequence_Success_Conversion.json', 'w') as file:
        json.dump(sequence_conversion_result, file, indent=4)
    with open('./Specification_Extrator/MQTT_V5/Parameter_Failure_Conversion.json', 'w') as file:
        json.dump(error_parameter_conversion, file, indent=4)
    with open('./Specification_Extrator/MQTT_V5/Sequence_Failure_Conversion.json', 'w') as file:
        json.dump(error_sequence_conversion, file, indent=4)

    print("Parameter Success Conversion Result: ", parameter_success_conversion)
    print("Sequence Success Conversion Result: ", sequence_success_conversion)
    print("Parameter Failure Conversion Result: ", parameter_failure_conversion)
    print("Sequence Failure Conversion Result: ", sequence_failure_conversion)



def packet_property_tagging(Packet_Property):
    tagging_dict = {}
    for constraint in Packet_Property:
        p_name = constraint["ParameterName"]

        if p_name in tagging_dict:
            pass
        else:
            tagging_dict[p_name] = {
                "Value": [],
                "Length": [],
                "Status": [],
                "Encoding": [],
                "Relation": []
            }
        
        tagging_dict[p_name][constraint["Property"]].append(constraint["Constrain"])
    return tagging_dict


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


def packet_relation_stratege():
    pass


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
            temp_sequence.append(
                {"Action": action, "Object": obj_name}.update(prepacket)
            )
        if "OperatingPacket" in specification_constraint:
            operating_packet = specification_constraint["OperatingPacket"]
            temp_sequence.append({"Action": action, "Object": obj_name}.update(operating_packet))
        if "PostPacket" in specification_constraint:
            post_packet = specification_constraint["PostPacket"]
            temp_sequence.append({"Action": action, "Object": obj_name}.update(post_packet))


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
            Pre_Conditions = M_Constraint.get("Pre-Condition", [])
            Specifications = M_Constraint.get("Specification", [])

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
                    # 处理序列无关的参数约束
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

