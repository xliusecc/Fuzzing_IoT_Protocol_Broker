import json
from pprint import pprint

# 从文件中读取JSON数据
with open("gpt_response/response_tran_01.json", "r") as json_file:
    json_data = json.load(json_file)

# 创建两个列表来存储满足和不满足条件的JSON对象
satisfying_json_data = []
packet_unsatisfying_json_data = []
constraint_unsatisfying_json_data = []
parameter_name_unsatisfying_json_data = []
unsatisfying_json_data = []
print(len(json_data))
# 遍历JSON数据
for item in json_data:
    ssp = item.get("SSP", {})  # 获取SSP对象，如果不存在则默认为空字典
    for key, value in ssp.items():
        for sub_key, sub_value in value.items():
            if isinstance(sub_value, list):
                for m_item in sub_value:

                    pre_condition = m_item.get("Pre-Condition", [])
                    specification = m_item.get("Specification", [])

                    # 检查条件并分别添加到相应的列表
                    if len(pre_condition) == 0 and len(specification) == 0:
                        unsatisfying_json_data.append(item)
                    else:
                        break_flag = 0
                        for spec_item in specification:
                            if ("Packet" in spec_item and len(spec_item["Packet"]) < 2):
                                packet_unsatisfying_json_data.append(item)
                                break_flag = 1
                                break
                            if ("Constrain" in spec_item and len(spec_item["Constrain"]) != 2):
                                constraint_unsatisfying_json_data.append(item)
                                break_flag = 1
                                break
                            if ("ParameterName" in spec_item and spec_item["ParameterName"] not in ["UsernameFlag",
                                                                                                         "PasswordFlag",
                                                                                                         "WillretainFlag",
                                                                                                         "WillFlag",
                                                                                                         "CleanStart",
                                                                                                         "Reserved",
                                                                                                         "ClientId",
                                                                                                         "WillTopic",
                                                                                                         "WillPayload",
                                                                                                         "Willqos",
                                                                                                         "Username",
                                                                                                         "Password",
                                                                                                         "Msg", "Topic",
                                                                                                         "Qos", "Index",
                                                                                                         "Retain",
                                                                                                         "Dup",
                                                                                                         "TopicNums",
                                                                                                         "NoLocal",
                                                                                                         "RetainAsPublished",
                                                                                                         "RetainHandling",
                                                                                                         "ReturnCode"]):
                                # unsatisfying_json_data.append(item)
                                parameter_name_unsatisfying_json_data.append(item)
                                break_flag = 1
                                break
                        if break_flag == 1:
                            break
                        for spec_item in pre_condition:
                            if ("Packet" in spec_item and len(spec_item["Packet"]) < 2):
                                packet_unsatisfying_json_data.append(item)
                                break_flag = 1
                                break
                            if ("Constrain" in spec_item and len(spec_item["Constrain"]) != 2):
                                constraint_unsatisfying_json_data.append(item)
                                break_flag = 1
                                break
                            if ("ParameterName" in spec_item and spec_item["ParameterName"] not in ["UsernameFlag",
                                                                                                         "PasswordFlag",
                                                                                                         "WillretainFlag",
                                                                                                         "WillFlag",
                                                                                                         "CleanStart",
                                                                                                         "Reserved",
                                                                                                         "ClientId",
                                                                                                         "WillTopic",
                                                                                                         "WillPayload",
                                                                                                         "Willqos",
                                                                                                         "Username",
                                                                                                         "Password",
                                                                                                         "Msg", "Topic",
                                                                                                         "Qos", "Index",
                                                                                                         "Retain",
                                                                                                         "Dup",
                                                                                                         "TopicNums",
                                                                                                         "NoLocal",
                                                                                                         "RetainAsPublished",
                                                                                                         "RetainHandling",
                                                                                                         "ReturnCode"]):
                                # unsatisfying_json_data.append(item)
                                packet_unsatisfying_json_data.append(item)
                                break_flag = 1
                                break
                        if break_flag == 1:
                            # break_flag = 0
                            break
                        else:
                            satisfying_json_data.append(item)

for item in satisfying_json_data:
    if item in packet_unsatisfying_json_data or item in constraint_unsatisfying_json_data or item in parameter_name_unsatisfying_json_data or item in unsatisfying_json_data:
        satisfying_json_data.remove(item)
        print('+++')

# 输出满足条件的JSON对象
print("满足条件的JSON对象：")
print(len(satisfying_json_data))
for item in satisfying_json_data:
    pprint(item)


# 输出不满足条件的JSON对象
print("\n不满足条件的JSON对象：")
print(len(unsatisfying_json_data))
for item in unsatisfying_json_data:
    pprint(item)

print("\npacket不满足条件的JSON对象：")
print(len(packet_unsatisfying_json_data))
for item in packet_unsatisfying_json_data:
    pprint(item)

print("\nconstraint不满足条件的JSON对象：")
print(len(constraint_unsatisfying_json_data))
for item in constraint_unsatisfying_json_data:
    pprint(item)

print("\nparametername不满足条件的JSON对象：")
print(len(parameter_name_unsatisfying_json_data))
for item in parameter_name_unsatisfying_json_data:
    pprint(item)
