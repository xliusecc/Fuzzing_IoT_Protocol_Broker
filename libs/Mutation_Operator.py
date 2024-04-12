import base64
import json
import random

from subprocess import Popen, PIPE, STDOUT
from mqtt_decoder.mqtt_decoder import decode_mqtt_packet


class Parameter_Operator:
    @staticmethod
    def check_constraint_value(constraint, packet_data):
        """
        Check if the given packet data satisfies the constraint specified in packet info.

        Args:
        - packet_info: Dictionary containing constraint information.
        - packet_data: Dictionary containing packet data to be checked.

        Returns:
        - True if the constraint is satisfied, False otherwise.
        """
        try:
            # Extract constraint details from packet_info
            parameter_name = constraint["ParameterName"]
            constraint_operator = constraint["Constraint"][0]
            constraint_value = constraint["Constraint"][1]

            # Extract value from packet_data based on parameter_name
            value = packet_data[parameter_name]

            # Check if the constraint is satisfied
            if constraint_operator == ">":
                return value > constraint_value
            elif constraint_operator == "<":
                return value < constraint_value
            elif constraint_operator == "=":
                return value == constraint_value
            elif constraint_operator == ">=":
                return value >= constraint_value
            elif constraint_operator == "<=":
                return value <= constraint_value
            else:
                # Unsupported operator
                return False
        except KeyError:
            # Missing keys in packet_info or packet_data
            return False

    @staticmethod
    def replace_comliance_data_to_templeate(constraint, packet_data):
        try:
            # Extract constraint details from packet_info
            parameter_name = constraint["ParameterName"]
            constraint_property = constraint["Property"]
            if constraint_property == "Value" or constraint_property == "Length":
                constraint_operator = constraint["Constraint"][0]
                constraint_value = constraint["Constraint"][1]
            elif constraint_property == "Status":
                constraint_value = constraint
            elif constraint_property == "Encoding":
                constraint_value = constraint
            elif constraint_property == "Relation":
                constraint_operator = constraint["Constraint"][0]
                constraint_relation_parameter = constraint["Constraint"][1][0]
                constraint_relation_value = constraint["Constraint"][1][1]
            else:
                # Unsupported operator
                return None
        except KeyError:
            # Missing keys in packet_info or packet_data
            return False

        if constraint_property == "Value":
            # Generate packet data satisfying the constraint
            if constraint_operator == ">":
                value = constraint_value + 1  # Ensure value is greater than constraint
            elif constraint_operator == "<":
                value = constraint_value - 1  # Ensure value is less than constraint
            elif constraint_operator == "=":
                value = constraint_value  # Use the exact constraint value
            elif constraint_operator == ">=":
                value = constraint_value  # Ensure value is equal to or greater than constraint
            elif constraint_operator == "<=":
                value = constraint_value  # Ensure value is equal to or less than constraint
            else:
                # Unsupported operator
                return None
        elif constraint_property == "Length":
            # Generate packet data satisfying the constraint
            if constraint_operator == ">":
                value = Parameter_Operator.generate_string(">", constraint_value)
            elif constraint_operator == "<":
                value = Parameter_Operator.generate_string("<", constraint_value)
            elif constraint_operator == "=":
                value = Parameter_Operator.generate_string("=", constraint_value)
            elif constraint_operator == ">=":
                value = Parameter_Operator.generate_string(">=", constraint_value)
            elif constraint_operator == "<=":
                value = Parameter_Operator.generate_string("<=", constraint_value)
            else:
                # Unsupported operator
                return None
        elif constraint_property == "Status":
            # Generate packet data satisfying the constraint
            if constraint_value == "SET":
                value = "SET"
            elif constraint_value == "UNSET":
                value = "UNSET"
            elif constraint_value == "ERROR":
                value = "ERROR"
            else:
                # Unsupported operator
                return None
        elif constraint_property == "Encoding":
            # Generate packet data satisfying the constraint
            value = "UTF-8"
        elif constraint_property == "Relation":
            # Generate packet data satisfying the constraint
            if constraint_operator == "SET":
                value = packet_data[constraint_relation_parameter] + constraint_relation_value
            elif constraint_operator == "UNSET":
                value = packet_data[constraint_relation_parameter].replace(constraint_relation_value, "")
            else:
                # Unsupported operator
                return None
        else:
            # Unsupported operator
            return None


        # Construct the packet data
        packet_data = {parameter_name: value}
        return packet_data

    @staticmethod
    def generate_string(operator, length, character=None):
        if character is None:
            character = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

        if operator == '=':
            return ''.join(random.choice(character) for _ in range(length))
        elif operator == '>':
            return ''.join(random.choice(character) for _ in range(random.randint(length + 1, length * 2)))
        elif operator == '<':
            return ''.join(random.choice(character) for _ in range(random.randint(0, length - 1)))
        elif operator == '>=':
            return ''.join(random.choice(character) for _ in range(random.randint(length, length * 2)))
        elif operator == '<=':
            return ''.join(random.choice(character) for _ in range(random.randint(0, length)))
        else:
            return "Invalid operator"


class Response_Parser(Parameter_Operator):
    @staticmethod
    def parse_ack_packet(constraint, response_hex_str):
        """
        parse_result = decode_mqtt_packet(hex_str)
        """
        # 评估返回的数据包类型
        pkt_type = {
            "AUTH": 240,
            "CONNACK": 32,
            "PINGRESP": 208,
            "PUBACK": 64,
            "PUBCOMP": 112,
            "PUBREC": 80,
            "DISCONNECT": 224
        }

        # property的编号
        property_num = {
            "Payload_Format_Indicator": 1,
            "Message_Expiry_Interval": 2,
            "Content_Type": 3,
            "Response_Topic": 8,
            "Correlation_Data": 9,
            "Subscription_Identifier": 11,
            "Session_Expiry_Interval": 17,
            "Assigned_Client_Identifier": 18,
            "Server_Keepalive": 19,
            "Authentication_Method": 21,
            "Authentication_Data": 22,
            "Request_Problem_Information": 23,
            # "WillDelayInterval": 24,
            "Request_Response_Information": 25,
            "Response_Information": 26,
            "Server_Reference": 28,
            "Reason_String": 31,
            "Receive_Maximum": 33,
            "Topic_Alias_Maximum": 34,
            "Topic_Alias": 35,
            "Maximum_QoS": 36,
            "Retain_Available": 37,
            "User_Property": 38,
            "Maximum_Packet_Size": 39,
            "Wildcard_Subscription_Available": 40,
            "Subscription_Identifier_Available": 41
            # "SharedSubscriptionAvailable": 42
        }

        # packet_idntifier

        parse_result = decode_mqtt_packet(response_hex_str)
        return parse_result

    @staticmethod
    def parse_local_packet():
        """
        parse_result = decode_mqtt_packet(hex_str)
        """
        # 打开文件
        with open("puback_pkt.txt", "r") as file:
            # 初始化一个空列表，用于存储提取出的 payload
            payloads = []

            # 逐行读取文件内容
            for line in file:
                # 检查当前行是否包含 "Sending payload:"，如果是则提取 payload 并添加到列表中
                if "Sending payload:" in line:
                    # 使用字符串切片提取 payload，并去除首尾的空白字符
                    payload = line.split("Sending payload:")[1].strip()
                    # 将提取出的 payload 添加到列表中
                    payloads.append(payload)
                    print(f"===={payload}====")

        for payload in payloads:
            # 使用 decode_mqtt_packet 函数解析 payload
            parse_result = decode_mqtt_packet(payload)
            if parse_result == -1:
                print("json.decoder.JSONDecodeError:")
                continue
            # 输出解析结果
            print(parse_result)

        # parse_result = decode_mqtt_packet(response_hex_str)
        # return parse_result

    @staticmethod
    def parse_constraint():
        """
        b代表数据包类型：240AUTH

        """
        pass


class Mutation_Operator(Parameter_Operator):
    @staticmethod
    def radamsa_fuzz(orinal_value):

        p = Popen(['./radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)

        try:
            if isinstance(orinal_value, int):
                fuzzed_str = p.communicate(input=str(orinal_value).encode())[0].decode(errors='replace')
            else:
                fuzzed_str = p.communicate(input=orinal_value.encode())[0].decode(errors='replace')
        except UnicodeDecodeError:
            fuzzed_str = orinal_value

        return fuzzed_str

    @staticmethod
    def parse_parameter_constraint(parameter_constraint_dict, seed_template):
        # 检查Pre_Condition和Specification的关系
        Pre_Conditions = parameter_constraint_dict.get("Pre-Condition", [])
        Specifications = parameter_constraint_dict.get("Specification", [])

        # 过滤存在前置条件但没有具体约束的转换结果
        # if (len(Pre_Conditions) > 0) and (len(Specifications) == 0):
        #     structure_failure_conversion.append(obj)
        #     continue

        # Status SET
        # value =
        # value >
        # value !=
        #                         "Constrain": [
        #                             "start",
        #                             "$share/"
        #                         ]

        # 解析无限制条件的约束
        if len(Pre_Conditions) == 0:
            for constraint in Specifications:
                # 解析约束
                if constraint["Property"] == "Status":
                    # 解析Status约束
                    mutation_value = Mutation_Operator.mutate_status_constraint(constraint)
                elif constraint["Property"] == "Value":
                    # 解析Value约束
                    mutation_value = Mutation_Operator.mutate_value_constraint(constraint)
                elif constraint["Property"] == "Encoding":
                    # 解析Encoding约束
                    mutation_value = Mutation_Operator.mutate_encoding_constraint(constraint)
                else:
                    # 未知约束类型
                    mutation_type = "Unknown"
                    mutation_value = constraint
            # 获取变异类型
            mutation_type = Pre_Conditions[0]


    @staticmethod
    def constraint_fuzz(constraint):
        # extract constraint
        pass

    @staticmethod
    def mutate_value_constraint(constraint):
        symbol = constraint[0]
        value = constraint[1]

        # 当约束值为null时转换为["=", "Null"]
        if value is None:
            return ["=", "Null"]
        # 当约束值未使用时转换为["=", "Unused"]
        elif value == "Unused":
            return ["=", "Unused"]
        # 当约束为通配符时转换
        elif isinstance(value, str) and value.startswith("!WC"):
            return ["!WC", ["#", "/", "+", "$"]]
        elif isinstance(value, str) and value.startswith("WC"):
            return ["WC", ["#", "/", "+", "$"]]
        # 当约束为位级要求时转换为["Bits", []]
        elif isinstance(value, list):
            return ["Bits", []]  # 填充规范要求的位值
        # 当约束为特定字符范围时转换为["in", "characters"]或["not in", "characters"]
        elif isinstance(value, str) and value.startswith(("in", "not in")):
            return [value.split()[0], value.split()[1]]
        # 当约束要求payload以字符串开头时转换为["start", "string"]
        elif value == "New":
            return ["start", "string"]
        else:
            return [symbol, value]

    @staticmethod
    def mutate_status_constraint(constraint):
        value = constraint[1]

        # 当约束对象为ParameterName时转换
        if isinstance(value, str) and value.startswith("ParameterName"):
            return ["SET", "UNSET", "ERROR"]  # 参数存在、不存在、或不符合规范
        # 当约束对象为PacketName时转换
        elif isinstance(value, str) and value.startswith("PacketName"):
            return ["Acknowledged", "Unacknowledged"]  # Packet成功确认或未确认
        else:
            return constraint

    @staticmethod
    def mutate_encoding_constraint(constraint):
        value = constraint[1]

        # Encoding约束只能为UTF-8，不需要转换
        return ["UTF-8"]


if __name__== "__main__":
    # test
    Response_Parser.parse_local_packet()