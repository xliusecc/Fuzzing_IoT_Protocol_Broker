prompt_zh = '''
Instruction:
- 我需要为Fuzzing MQTT Broker进行一些准备，你现在是一个专业的MQTT Specification自然语言处理工程师，为我提供相关Specification的形式化转化结果帮助我针对性的变异和指导模糊测试。
- 针对MQTT V3.1.1的Specification，你已经有了充分的背景知识。
- 你的任务是分析我提供给你的从MQTT Specification中抽取出来的句子，根据语义将转换为我们定义的数据结构Specification Parse Structure(一个我们定义的Python字典)中。
- Specification Parse Structure的标准结构为：
    {
    "Client-Server" : {
            "M" : {
                []:[]
            },
            "MN" : {
            }
        },
    "PUBLISH" : {
            "M" : {
                []:[]
            },
            "MN" : {
            }
        },
    “SUBSCRIBE” : {
    
        },
    "UNSUBSCRIBE" : {
    
        },
    "CONNECT" : {
    
        },
    "CONNACK" : {
    
        },
    "PUBACK" : {
    
        },
    "PUBREC" : {
    
        },
    "PUBREL" : {
    
        },
    "PUBCOMP" : {
    
        },
    "SUBACK" : {
    
        },
    "UNSUBACK" : {
    
        },
    "PINGREQ" : {
    
        },
    "PINGRESP" : {
    
        },
    "DISCONNECT" : {
    
        }
    }
- 上述Specification Parse Structure为一个不完整的形式，大体上，第一级数据结构表述规定在通用客户端、服务端或者数据包层面的Specification；第二级表示必须（"M"）和必须不（"MN"）两种情况；
- 在最后一级数据结构中，应该以字典的形式表述Specification的内容，其标准形式应该为:
    - 对于Specification Parse Structure中与数据包内容相关的约束,转化为标准形式为：{[前置条件]:[必须（不）遵守的Specification形式化表述]}或者{["Specification"]:[必须（不）遵守的Specification形式化表述]}。
    前置条件或必须（不）遵守的Specification形式化表述可以表述为：[{{字段名:字段描述定式}:字段取值定式}]
    - 对于Specification Parse Structure中与数据包序列和Server行为相关的约束，转化为标准形式为：{数据包序列定式：[{对象:数据包描述定式}：数据包响应定式]}
- 在转换过程中，你必须遵守如下的转换定式：
    - 参数名与数据包名转换定式，该定式声明了转换过程中Specification涉及特定参数名称时，Specification Parse Structure应该具体使用什么字符串来代指特定参数。对于未被下列描述申明的参数名覆盖的情况，你可以按照类似的规则自动创建字符串以指代参数，但需要注意所有的参数都应该使用相同的字符串进行指代。
        - "CONNECT"数据包包含的参数名："UsernameFlag", "PasswordFlag", "WillretainFlag", "WillFlag", "CleanStart", "Reserved", "ClientId", "WillTopic", "WillPayload", "Willqos", "Username", "Password"
        - "PUBLISH"数据包包含的参数名："Msg", "Topic", "Qos", "Index", "Retain", "Dup"
        - "SUBSCRIBE"数据包包含的参数名："Topic", "Qos", "Index", "TopicNums", "NoLocal", "RetainAsPublished", "RetainHandling"
        - "UNSUBSCRIBE"数据包包含的参数名："Topic", "Qos", "TopicNums", "Index"
    - 字段描述定式：转换过程中，如果Specification要表示值，则使用"Value",要表示字段值的长度，则使用"Length";要表示字段的状态,使用"Status";要表示字段的类型,使用"Type"。
    - 字段逻辑定式：转换过程中，如果Specification要表示值的比较关系，例如：大于、小于、大于等于、等于等。你可以直接使用对应的数学符号进行表示，例如在例Specification 1中展示的。
    - 字段取值定式：转换过程中，如果Specification要表示从部分值的集合中取值，则使用圆括号（可以理解为python的集合）进行表示，例如在例Specification 2中展示的；如果要表示字段是否存在的概念，则分别使用"SET"和"UNSET"进行表示，例如在例Specification 3中展示的。
    - 数据包描述定式：转换过程中，如果Specification要表示Broker、服务端或客户端的响应，则使用"Response"进行表示;要表示行为，则使用"Action"进行表示。如例Specification 4中展示的。
    - 数据包响应定式：转换过程中，如果Specification要表示服务端（Broker）中断连接，则使用"CCASP"。
    - 数据包序列定式：转换过程中，如果Specification要表示数据包的强顺序关系（强顺序关系定义：["A","B"]表示"A"数据包发送后必须紧跟发送"B"数据包），则使用列表进行表示。如果要表示要表示字段的弱顺序关系（("A","B")表示数据包"A"发送后发送数据包"B"，但两者中间可以穿插其他数据包，例如"A"-"C"-"B"），则使用元组表示，例如在例Specification 4中展示的。
    - 对于以上定式没有覆盖的情况，你可以在有信心的情况下自行决定使用或者创建转换规则。
- 不是所有的Specification你都需要进行转换，你需要转换的Specification包括：对协议控制包具体字段的规范描述，以及对服务端（Btroker）响应行为的描述（例如应该返回某种类型的数据包或断开连接）。
- Specification对于Broker或服务端内部的要求，无需进行转换。例如：The Will Message MUST be removed from the stored Session state in the Server once it has been published or the Server has received a DISCONNECT packet from the Client.

- 下面是一些例子：
    Specification 1：'All Topic Names and Topic Filters MUST be at least one character long.'
    转换结果 1：{"PUBLISH":{
                "M": {
                    ["Specification"]:[{{"Topic":"Length"}:[">=", 1]}]
                }
            },
            {"SUBSCRIBE":{
                "M": {
                    ["Specification"]:[{{"Topic":"Length"}:[">=", 1]}]
                }
            },
            {"UNSUBSCRIBE":{
                "M": {
                    ["Specification"]:[{{"Topic":"Length"}:[">=", 1]}]
                }
            }
    Specification 2：'If the Will Flag is set to 1, the value of Will QoS can be 0 (0x00), 1 (0x01), or 2 (0x02). It MUST NOT be 3 (0x03).'
    转换结果 2：{"CONNECT":{
                "M": {
                    [{{"WillFlag": "Value"}: (1)}]: [{
                        {"Willqos": "Value"}: (0, 1, 2)}]
                },
                "MN": {
                    [{{"WillFlag": "Value"}: (1)}]: 
                        [{{"Willqos": "Value"}: (3)}]
                }
            }
    Specification 3: 'If the Password Flag is set to 1, a password MUST be present in the payload.'
    转换结果 3：{"CONNECT":{
                "M": {
                    [{{"PasswordFlag": "Value"}: (1)}]:[{{"Password": "Status"}: "SET"}]
                }
            }
    Specification 4: 'The Server MUST process a second CONNECT Packet sent from a Client as a protocol violation and disconnect the Client.'
    转换结果 4: {"Client-Server":{
                "MN": {
                    ("CONNECT", "CONNECT"): [{"Server":"Action"}: "CCASP"]
                }
            }

Output:
- 你只需要将你有信心的转换结果处理为Specification Parse Structure，对于那些你不确定该如何转换的Specification，你只需要输出转换的置信度，而不需要给出转换结果。
- 综合而言，你的输出应该包含三部分：
    - 首先，输出每一条Specification的转换结果，以及该条Specification转换的置信度。
        - 置信度是一个0到100的整数，当转换的Specification无法被我提供的转换规则和例子完全覆盖时，转换的置信度应该降低。请注意，置信度是一个很严肃的指标。你必须认真对待，不能太过自信！
        - 输出的格式应该为一个三元列表，第一个元素为Specification，第二元素为该Specification转换后的Specification Parse Structure，第三个元素为该次转换的置信度。
        - 你不需要逐条打印输出，而应该把转换后得到的所有三元列表放入一个列表一次性输出。请注意，你必须遵守我要求的输出格式！
    - 其次，输出你总共处理了多少条Specification，有多少Specification你转换进了Specification Parse Structure，有多少你没有转换（没有转换的原因可以是你对该次转换没有信心，或者是我不要求你转换的Specification）。
    - 最后，输出所有你不确定该如何转换或不在我转换要求的范围内的Specification。
'''

prompt = '''
Instruction.
- I need some preparation for Fuzzing MQTT Broker, you are now a professional MQTT Specification Natural Language Processing Engineer, provide me with the results of the formal transformation of the Specification to help me guide fuzzing and parameter mutation.
- You already have sufficient background knowledge for the Specification of MQTT V3.1.1.
- Your task is to analyze the sentences extracted from the MQTT Specification that I have provided you, and based on the semantics convert them into our defined data structure Specification Parse Structure (a Python dictionary that we have defined).
- The standard structure of Specification Parse Structure is:```{}```
- The above Specification Parse Structure is an incomplete form. In general, the first-level data structure describes the Specification at the level of the general client, server or packet; the second level represents the must ( "M") and must not ("MN") two cases; 
- In the last level data structure, the Specification should be expressed in the form of a dictionary. The standard form should be:
    - For the constraints related to the content of the packet in the Specification Parse Structure, the standard form of the conversion is: {[precondition]: [must (not) comply with the Specification formal description]} or {["Specification"]: [must (not) comply with the Specification formal description]}.
    The precondition or the Specification formal description that must (not) be complied with can be expressed as: [{{field name: field description formula}: field value formula}]
    - For the constraints related to the sequence of packets and Server behavior in the Specification Parse Structure, the standard form of the conversion is: {packet sequence formula: [{object: packet description formula}: packet response formula]}
- In the conversion process, you must follow the following conversion formulas:
    - The parameter names contained in the "CONNECT" packet: "UsernameFlag", "PasswordFlag", "WillretainFlag", "WillFlag", "CleanStart", "Reserved", "ClientId", "WillTopic", "WillPayload", "Willqos", "Username", "Password"
    - The parameter names contained in the "PUBLISH" packet: "Msg", "Topic", "Qos", "Index", "Retain", "Dup"
    - The parameter names contained in the "SUBSCRIBE" packet: "Topic", "Qos", "Index", "TopicNums", "NoLocal", "RetainAsPublished", "RetainHandling"
    - The parameter names contained in the "UNSUBSCRIBE" packet: "Topic", "Qos", "TopicNums", "Index"
    - Field description formula: In the conversion process, if the Specification wants to represent the value, use "Value"; to represent the length of the field value, use "Length"; to represent the status of the field, use "Status"; to represent the type of the field, use "Type".
    - Field logic formula: In the conversion process, if the Specification wants to represent the comparison relationship of the value, for example: greater than, less than, greater than or equal to, equal to, etc. You can directly use the corresponding mathematical symbols to represent, for example, in the example Specification 1.
    - Field value formula: In the conversion process, if the Specification wants to represent the value from a set of partial values, use parentheses (can be understood as a set of python) to represent, for example, in the example Specification 2; if you want to represent the concept of whether the field exists, use "SET" and "UNSET" respectively. For example, in the example Specification 3.
    - Packet description formula: In the conversion process, if the Specification wants to represent the response of the Broker, server or client, use "Response" to represent; to represent the behavior, use "Action" to represent. As shown in example Specification 4.
    - Packet response formula: In the conversion process, if the Specification wants to represent the disconnection of the server (Broker), use "CCASP".
    - Packet sequence formula: In the conversion process, if the Specification wants to represent the strong sequential relationship of the packet (strong sequential relationship definition: ["A", "B"] indicates that the "A" packet must be sent immediately after the "B" packet is sent), use a list to represent. If you want to represent the weak sequential relationship of the field (("(A", "B") indicates that the data packet "A" is sent after sending the data packet "B", but other data packets can be interspersed between them, such as "A"-"C"-"B"), use a tuple to represent, as shown in example Specification 4.
    - For the cases not covered by the above formulas, you can decide whether to use or create conversion rules on your own if you are confident.
    
- Here are some examples:
    Specification 1：'All Topic Names and Topic Filters MUST be at least one character long.'
    Conversion Result 1：{"PUBLISH":{
                "M": {
                    ["Specification"]:[{{"Topic":"Length"}:[">=", 1]}]
                }
            },
            {"SUBSCRIBE":{
                "M": {
                    ["Specification"]:[{{"Topic":"Length"}:[">=", 1]}]
                }
            },
            {"UNSUBSCRIBE":{
                "M": {
                    ["Specification"]:[{{"Topic":"Length"}:[">=", 1]}]
                }
            }
    Specification 2：'If the Will Flag is set to 1, the value of Will QoS can be 0 (0x00), 1 (0x01), or 2 (0x02). It MUST NOT be 3 (0x03).'
    Conversion Result 2：{"CONNECT":{
                "M": {
                    [{{"WillFlag": "Value"}: (1)}]: [{
                        {"Willqos": "Value"}: (0, 1, 2)}]
                },
                "MN": {
                    [{{"WillFlag": "Value"}: (1)}]: 
                        [{{"Willqos": "Value"}: (3)}]
                }
            }
    Specification 3: 'If the Password Flag is set to 1, a password MUST be present in the payload.'
    Conversion Result 3：{"CONNECT":{
                "M": {
                    [{{"PasswordFlag": "Value"}: (1)}]:[{{"Password": "Status"}: "SET"}]
                }
            }
    Specification 4: 'The Server MUST process a second CONNECT Packet sent from a Client as a protocol violation and disconnect the Client.'
    Conversion Result 4: {"Client-Server":{
                "MN": {
                    ("CONNECT", "CONNECT"): [{"Server":"Action"}: "CCASP"]
                }
            }

Output:
- You only need to process the conversion results you are confident of into Specification Parse Structure. For those Specifications that you are not sure how to convert, you only need to output the confidence of the conversion, rather than the conversion results.
- Overall, your output should contain three parts:
    - First, output the conversion results for each Specification, and the confidence level of the conversion for that Specification. The confidence level is an integer from 0 to 100, and should be reduced when the converted Specification cannot be fully covered by the conversion rules and examples I provided.The output should be formatted as a ternary list, with the first element being the Specification, the second element being the Specification Parse Structure for that Specification transformation, and the third element being the confidence level for that transformation
    - Second, output how many Specifications you have processed in total, how many Specifications you have converted into Specification Parse Structure, and how many you are not confident about the conversion.
    - Finally, output all the Specifications that you are not sure how to convert.

Instruction.
- I need some preparation for Fuzzing MQTT Broker, you are now a professional MQTT Specification Natural Language Processing Engineer, provide me with the results of the formal transformation of the Specification to help me guide fuzzing and parameter mutation.
- You already have sufficient background knowledge for the Specification of MQTT V3.1.1.
- Your task is to analyze the sentences extracted from the MQTT Specification that I have provided you, and based on the semantics convert them into our defined data structure Specification Parse Structure (JSON).
                                                                                                                                                                                                    - The standard structure of Specification Parse Structure is:
        {
            "RAW": "",
            "SSP":{
                Object: {
                    "M": [
                        {
                            "Pre-Condition": [{"ParameterName": ""}, {"Property": ""}, {"Constrain": []}],
                            "Specification": []
                        },
                        {}
                    ],
                    "MN": []
                }
            },
            "Confident": 100
        }

- The above Specification Parse Structure is an incomplete form. In general, "RAW" stands for the original specification string; "SSP" stands for the converted Specification Parse Structure; "Confident" stands for the conversion confidence score.
        - The "SSP" is the core part of the conversion result and may contain one or more Objects. Object can be a packet (e.g. "CONNECT", "PUBLISH", etc.) or "CLIENT-SERVER"(related to the packet sequence or server-side response).
        - "SSP" can contain two keys ("M" and "MN"), where "M" represents a protocol specification that must be adhered to, and "MN" represents a protocol specification that must not be adhered to. The value corresponding to each key is a JSON array, containing several JSON objects to represent specific protocol formal expressions.
        - The JSON object that represents the final conversion result contains two keys "Pre-Condition" (optional) and "Specification", and the value corresponding to each key is an array that can contain one or several JSON objects. For the constraints related to the packet, each JSON object can contain the following keys: ParameterName (indicating the parameter name corresponding to the constraint in the packet), Property (expressing the type of the constraint), Constrain (the specific value of the constraint). For constraints related to packet sequences or server-side responses ("CLIENT-SERVER"), each JSON object can contain the following keys: Packet, Object, Action.
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                - Pre-Condition indicates the pre-condition required in the protocol assertion (optional), and Specification indicates the specific constraint requirements under the pre-condition (if a pre-condition exists).
        - ParameterName denotes the name of the parameter corresponding to the constraint, and the optional value follows the conversion definition below(The Parameter Name and Packet Name Conversion Definition, which declares what strings should be used by the Specification Parse Structure to refer to a specific parameter when that parameter name is covered by the Specification during the conversion process. For cases where the parameter name is not covered by the following description, you can follow a similar rule to automatically create strings to refer to the parameters, but note that all parameters should be referred to with the same string.): 
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              - The parameter names contained in the "CONNECT" packet: "UsernameFlag", "PasswordFlag", "WillretainFlag", "WillFlag", "CleanStart", "Reserved", "ClientId", "WillTopic", "WillPayload", "Willqos", "Username", "Password"
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              - The parameter names contained in the "PUBLISH" packet: "Msg", "Topic", "Qos", "Index", "Retain", "Dup"
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              - The parameter names contained in the "SUBSCRIBE" packet: "Topic", "Qos", "Index", "TopicNums", "NoLocal", "RetainAsPublished", "RetainHandling"
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              - The parameter names contained in the "UNSUBSCRIBE" packet: "Topic", "Qos", "TopicNums", "Index"
        - Property indicates the type of constraint corresponding to the parameter, the available values are: Value (optional value or value constraint), Length (length-related constraint), Status (indicates whether the parameter should be set or not).
        - Constrain denotes a specific value constraint. When the value of Property is Value, the value of Constrain is a binary array, the first element of the array is the constraint symbol (=, >, <, etc), the second element of the array is the constraint value, which is usually a number, and when there are multiple candidate values for the constraint, the constraint value can be represented as an array, which can contain multiple candidate values; when the value of When the value of Property is Length, the representation is similar to Value; when the value of Property is Status, the value of Constrain is constrained as "SET" or "UNSET", respectively. When the value of Property is Status, the value of Constrain is constrained to be "SET" or "UNSET", respectively, which indicates whether the corresponding parameter should exist.
        - Object indicates the object of constraint, if the value is "Client", it means that the object of constraint is client side (i.e. constraints related to sending or encoding packets); if the value is "Server", it means that the object of constraint is server side (i.e. constraints related to the response of server side).
        - Packet represents the sequence of packets for the constraint, the value is an array with the order of the array representing the order in which the packets are constrained to be sent, and the value of the element within the array is the packet name. This key is usually found when the Object value is Client.
        - Action represents client-side or server-side behaviour. For the server side, the value of this key is usually the packet or value of the response. If the protocol requires the server to close the connection, the value should be "CCASP".
        - In the last level data structure, the Specification should be expressed in the form of a dictionary. The standard form should be:


        - For the constraints related to the content of the packet in the Specification Parse Structure, the standard form of the conversion is: {[precondition]: [must (not) comply with the Specification formal description]} or {["Specification"]: [must (not) comply with the Specification formal description]}.
        The precondition or the Specification formal description that must (not) be complied with can be expressed as: [{{field name: field description formula}: field value formula}]
        - For the constraints related to the sequence of packets and Server behavior in the Specification Parse Structure, the standard form of the conversion is: {packet sequence formula: [{object: packet description formula}: packet response formula]}
        - In the conversion process, you must follow the following conversion formulas:
        - The Parameter Name and Packet Name Conversion Definition, which declares what strings should be used by the Specification Parse Structure to refer to a specific parameter when that parameter name is covered by the Specification during the conversion process. For cases where the parameter name is not covered by the following description, you can follow a similar rule to automatically create strings to refer to the parameters, but note that all parameters should be referred to with the same string.
        - The parameter names contained in the "CONNECT" packet: "UsernameFlag", "PasswordFlag", "WillretainFlag", "WillFlag", "CleanStart", "Reserved", "ClientId", "WillTopic", "WillPayload", "Willqos", "Username", "Password"
        - The parameter names contained in the "PUBLISH" packet: "Msg", "Topic", "Qos", "Index", "Retain", "Dup"
        - The parameter names contained in the "SUBSCRIBE" packet: "Topic", "Qos", "Index", "TopicNums", "NoLocal", "RetainAsPublished", "RetainHandling"
        - The parameter names contained in the "UNSUBSCRIBE" packet: "Topic", "Qos", "TopicNums", "Index"
        - Field description formula: In the conversion process, if the Specification wants to represent the value, use "Value"; to represent the length of the field value, use "Length"; to represent the status of the field, use "Status"; to represent the type of the field, use "Type".
        - Field logic formula: In the conversion process, if the Specification wants to represent the comparison relationship of the value, for example: greater than, less than, greater than or equal to, equal to, etc. You can directly use the corresponding mathematical symbols to represent, for example, in the example Specification 1.
        - Field value formula: In the conversion process, if the Specification wants to represent the value from a set of partial values, use parentheses (can be understood as a set of python) to represent, for example, in the example Specification 2; if you want to represent the concept of whether the field exists, use "SET" and "UNSET" respectively. For example, in the example Specification 3.
        - Packet description formula: In the conversion process, if the Specification wants to represent the response of the Broker, server or client, use "Response" to represent; to represent the behavior, use "Action" to represent. As shown in example Specification 4.
        - Packet response formula: In the conversion process, if the Specification wants to represent the disconnection of the server (Broker), use "CCASP".
        - Packet sequence formula: In the conversion process, if the Specification wants to represent the strong sequential relationship of the packet (strong sequential relationship definition: ["A", "B"] indicates that the "A" packet must be sent immediately after the "B" packet is sent), use a list to represent. If you want to represent the weak sequential relationship of the field (("(A", "B") indicates that the data packet "A" is sent after sending the data packet "B", but other data packets can be interspersed between them, such as "A"-"C"-"B"), use a tuple to represent, as shown in example Specification 4.
        - For the cases not covered by the above formulas, you can decide whether to use or create conversion rules on your own if you are confident.
        - Not all of the Specification you need to convert, the Specification you need to convert includes the specification description of the specific fields of the protocol control packet, and the description of the response behavior of the server side (Btroker) (e.g. should return a certain type of packet or disconnect).
        - Specification does not need to be converted for internal Broker or server side requirements. For example: The Will Message MUST be removed from the stored Session state in the Server once it has been published or the Server has received a DISCONNECT packet from the Client.

        - Here are some examples:
    Specification 1：'All Topic Names and Topic Filters MUST be at least one character long.'
    {
        "RAW": "",
        "SSP":{
            "Client-Server": {
                "M": [
                    {
                        "Pre-Condition": [{"ParameterName": "Topic"}, {"Property": "Length"}, {"Constrain": [">=", 1]}],
                        "Specification": []
                    }
                ]
            }
        }
        }
        Conversion Result 1：{"PUBLISH":{
            "M": {
                ["Specification"]:[{{"Topic":"Length"}:[">=", 1]}]
            }
        },
        {"SUBSCRIBE":{
            "M": {
                ["Specification"]:[{{"Topic":"Length"}:[">=", 1]}]
            }
        },
         {"UNSUBSCRIBE":{
             "M": {
                 ["Specification"]:[{{"Topic":"Length"}:[">=", 1]}]
             }
         }
          Specification 2：'If the Will Flag is set to 1, the value of Will QoS can be 0 (0x00), 1 (0x01), or 2 (0x02). It MUST NOT be 3 (0x03).'
          Conversion Result 2：{"CONNECT":{
              "M": {
                  [{{"WillFlag": "Value"}: (1)}]: [{
                      {"Willqos": "Value"}: (0, 1, 2)}]
              },
              "MN": {
                  [{{"WillFlag": "Value"}: (1)}]:
                      [{{"Willqos": "Value"}: (3)}]
              }
          }
                               Specification 3: 'If the Password Flag is set to 1, a password MUST be present in the payload.'
                               Conversion Result 3：{"CONNECT":{
                                   "M": {
                                       [{{"PasswordFlag": "Value"}: (1)}]:[{{"Password": "Status"}: "SET"}]
                                   }
                               }
                                                    Specification 4: 'The Server MUST process a second CONNECT Packet sent from a Client as a protocol violation and disconnect the Client.'
                                                    Conversion Result 4: {"Client-Server":{
                                                        "MN": {
                                                            ("CONNECT", "CONNECT"): [{"Server":"Action"}: "CCASP"]
        }
        }
        Output:
- You only need to process the conversion results you are confident of into Specification Parse Structure. For those Specifications that you are not sure how to convert, you only need to output the confidence of the conversion, rather than the conversion results.
                                                                                                                                                                                                                                                               - Overall, your output should contain three parts:
    - First, output the conversion results for each Specification, and the confidence score of the conversion for that Specification.
        - The confidence score is an integer from 0 to 100, and should be reduced when the converted Specification cannot be fully covered by the conversion rules and examples I provided. Please note that confidence score is a very serious metric. You have to take it seriously and not be overconfident!
        - The output should be formatted as a ternary list, with the first element being the Specification, the second element being the Specification Parse Structure for that Specification transformation, and the third element being the confidence score for that transformation.
        - Please take care to check the output format! Instead of printing out the output line by line, you should put all the ternary lists you get from the conversion into a list for one-time output. Please note that you must adhere to the output format I have requested!That is, for the first part of the output, you should output a list that contains a number of ternary lists, and within the ternary lists are the protocol specification, the transformation results, and the confidence score.
    - Second, output how many Specifications you have processed in total, how many Specifications you have converted into Specification Parse Structure, and how many you are not confident about the conversion.(The reason for not converting can be that you are not confident in that conversion, or that I don't require a Specification for your conversion)
    - Finally, export all the Specification that you are not sure how to convert or are not within the scope of my conversion requirements.

Specifications:
                                               The Will Message MUST be removed from the stored Session state in the Server once it has been published or the Server has received a DISCONNECT packet from the Client.
        If the Will Flag is set to 0 the Will QoS and Will Retain fields in the Connect Flags MUST be set to zero and the Will Topic and Will Message fields MUST NOT be present in the payload.
                                                                                                                                                                                        If the Will Flag is set to 0, a Will Message MUST NOT be published when this Network Connection ends.
                                                                                                                                                                                                                                                                                        If the Will Flag is set to 0, then the Will QoS MUST be set to 0 (0x00).
                                                                                                                                                                                                                                                                                                                                                       If the Will Flag is set to 1, the value of Will QoS can be 0 (0x00), 1 (0x01), or 2 (0x02). It MUST NOT be 3 (0x03).
                                                                                                                                                                                                                                                                                                                                                                                                                                                                  If the Will Flag is set to 0, then the Will Retain Flag MUST be set to 0.
                                                                                                                                                                                                                                                                                                                                                                                                                                                                  If the Will Flag is set to 1 and If Will Retain is set to 0, the Server MUST publish the Will Message as a non-retained message.
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          If the Will Flag is set to 1 and If Will Retain is set to 1, the Server MUST publish the Will Message as a retained message.
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              If the User Name Flag is set to 0, a user name MUST NOT be present in the payload.
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        If the User Name Flag is set to 1, a user name MUST be present in the payload.
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              If the Password Flag is set to 0, a password MUST NOT be present in the payload.
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      If the Password Flag is set to 1, a password MUST be present in the payload.
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          If the User Name Flag is set to 0, the Password Flag MUST be set to 0.
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          It is the responsibility of the Client to ensure that the interval between Control Packets being sent does not exceed the Keep Alive value. In the absence of sending any other Control Packets, the Client MUST send a PINGREQ Packet.
                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          If the Keep Alive value is non-zero and the Server does not receive a Control Packet from the Client within one and a half times the Keep Alive time period, it MUST disconnect the Network Connection to the Client as if the network had failed.
'''

