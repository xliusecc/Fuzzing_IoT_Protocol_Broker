import base64
import json
import random

from subprocess import Popen, PIPE, STDOUT
from mqtt_decoder.mqtt_decoder import decode_mqtt_packet


class Parameter_Operator:
    def __init__(self, config):
        self.load_parameter_constraint(config["parameter_constraints_json_path"])
        self.parameter_constraint = {
            "CONNECT": [],
            "CONNACK": [],
            "AUTH": [],
            "PUBLISH": [],
            "PUBACK": [],
            "PUBREC": [],
            "PUBREL": [],
            "PUBCOMP": [],
            "SUBSCRIBE": [],
            "SUBACK": [],
            "UNSUBSCRIBE": [],
            "UNSUBACK": [],
            "PINGREQ": [],
            "PINGRESP": [],
            "DISCONNECT": []
        }

    def load_parameter_constraint(self, file_path):
        """
        Load parameter constraints from a JSON file.

        Args:
        - file_path: Path to the JSON file containing parameter constraints.

        Returns:
        - Dictionary containing parameter constraints.
        """
        try:
            with open(file_path, "r") as file:
                parameter_constraints = json.load(file)
        except FileNotFoundError:
            parameter_constraints = {}

        for constraint in parameter_constraints:
            for spec in constraint["Parameter"]:
                packet_name = spec["Specification"][0]["PacketName"]
                self.parameter_constraint[packet_name].append(spec)

    def mutate_from_constraint(self, packet_name, test_case_template):
        constraint = random.choice(self.parameter_constraint[packet_name])
        Pre_Conditions = constraint.get("Pre-Condition", [])
        Specification = constraint.get("Specification", [])
        if len(Pre_Conditions) != 0:
            # 解析约束中的前置条件
            for pre_c in Pre_Conditions:
                # property = Pre_Conditions["Property"]
                self.replace_compliance_data_to_templeate(pre_c, test_case_template)
        else:
            for spec in Specification:
                self.mutate_data_to_template(spec, test_case_template)

    @staticmethod
    def I_dont_kone_whats_this(constraint):
        """
        Parse the given constraint and return the corresponding value.

        Args:
        - constraint: List containing constraint details.

        Returns:
        - Value satisfying the constraint.
        """
        try:
            # Extract constraint details
            constraint_operator = constraint[0]
            constraint_value = constraint[1]

            # Parse the constraint
            if constraint_operator == "Bits":
                # Generate a value satisfying the bit-level constraint
                value = Parameter_Operator.generate_bits(constraint_value)
            elif constraint_operator == "in":
                # Generate a value from the given character set
                value = random.choice(constraint_value)
            elif constraint_operator == "not in":
                # Generate a value not present in the given character set
                value = random.choice([c for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" if c not in constraint_value])
            elif constraint_operator == "start":
                # Generate a value starting with the given string
                value = constraint_value + Parameter_Operator.generate_string("=", 10)
            elif constraint_operator == "WC":
                # Generate a value containing the given wildcard character
                value = random.choice(constraint_value) + Parameter_Operator.generate_string("=", 10)
            elif constraint_operator == "!WC":
                # Generate a value not containing the given wildcard character
                value = random.choice([c for c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" if c not in constraint_value]) + Parameter_Operator.generate_string("=", 10)
            else:
                # Unsupported operator
                value = None
        except KeyError:
            # Missing keys in constraint
            value = None
        return value

    def check_constraint_value(self, constraint, packet_data):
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

    def replace_compliance_data_to_templeate(self, constraint, packet_data):
        parameter_name = constraint["ParameterName"]
        constraint_property = constraint["Property"]
        if constraint_property == "Value" or constraint_property == "Length":
            constraint_operator = constraint["Constraint"][0]
            constraint_value = constraint["Constraint"][1]
        elif constraint_property == "Status":
            constraint_value = constraint
        elif constraint_property == "Encoding":
            constraint_value = constraint
        elif constraint_property == "Relation" or constraint_property == "Length-Relation":
            constraint_operator = constraint["Constraint"][0]
            constraint_relation_parameter = constraint["Constraint"][1][0]
            constraint_relation_value = constraint["Constraint"][1][1]
        else:
            # Unsupported operator
            return None
        # except KeyError:
        #     # Missing keys in packet_info or packet_data
        #     return False

        if constraint_property == "Value":
            # if constraint_value == "Null":
            #     self.generate_string()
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
            elif constraint_operator == "!=":
                # 判断是否为int类型或str类型，根据类型生成数据
                if isinstance(constraint_value, int):
                    value = constraint_value + 1  # Ensure value is not equal to constraint
                elif isinstance(constraint_value, str):
                    value = constraint_value + self.generate_string("=", random.randint(1, 10))  # Ensure value is not equal to constraint
            # elif constraint_operator == "WC":
            #     value = constraint_value + self.generate_string("=", random.randint(1, 10))  # Ensure value contains the wildcard character
            # elif constraint_operator == "!WC":
            #     value = packet_data[constraint] + self.generate_string("=", random.randint(1, 10))  # Ensure value does not contain the wildcard character
            elif constraint_operator == "start":
                value = constraint_value + self.generate_string("=", random.randint(0, 10))  # Ensure value starts with the given string
            elif constraint_operator == "in":
                value = self.generate_string("=", random.randint(1, 10), character=constraint_value)  # Ensure value is in the given character set
            elif constraint_operator == "not in":
                value = self.generate_string("=", random.randint(1, 10), not_used_charater=constraint_value)  # Ensure value is not in the given character set
            else:
                # Unsupported operator
                return None
        elif constraint_property == "Length":
            # Generate packet data satisfying the constraint
            value = self.generate_string(constraint_operator, constraint_value)

        elif constraint_property == "Status":
            # Generate packet data satisfying the constraint
            # if constraint_value == "SET":
            #     value = "SET"
            if constraint_value == "UNSET":
                value = None
            elif constraint_value == "ERROR":
                value = Mutation_Operator.radamsa_fuzz(packet_data[parameter_name])
            else:
                # Unsupported operator
                return None
        elif constraint_property == "Encoding":
            # Generate packet data satisfying the constraint
            value = Mutation_Operator.radamsa_fuzz(packet_data[parameter_name])
        # elif constraint_property == "Length-Relation":
        #     # Generate packet data satisfying the constraint
        #     value = self.generate_string(constraint_operator, len(packet_data[constraint_relation_parameter]))
        #     if constraint_operator == "=":
        #         value = constraint_relation_parameter
        else:
            # Unsupported operator
            return None

        # Construct the packet data
        packet_data[parameter_name] = value
        # packet_data = {parameter_name: value}
        return packet_data

    def mutate_data_to_template(self, constraint, packet_data):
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

        if constraint_property == "Value":
            # if constraint_value == "Null":
            #     self.generate_string()
            # Generate packet data satisfying the constraint
            if constraint_operator == ">":
                value = constraint_value - 1  # Ensure value is greater than constraint
            elif constraint_operator == "<":
                value = constraint_value + 1  # Ensure value is less than constraint
            elif constraint_operator == "=":
                # 判断是否为int类型或str类型，根据类型生成数据
                if isinstance(constraint_value, int):
                    value = constraint_value + 1  # Ensure value is not equal to constraint
                elif isinstance(constraint_value, str):
                    value = constraint_value + self.generate_string("=", random.randint(1, 10))  # Ensure value is not equal to constraint
            elif constraint_operator == ">=":
                value = constraint_value - 1  # Ensure value is equal to or greater than constraint
            elif constraint_operator == "<=":
                value = constraint_value + 1  # Ensure value is equal to or less than constraint
            elif constraint_operator == "!=":
                if constraint_value == "Null":
                    value = None
                else:
                    value = constraint_value  # Use the exact constraint value
        elif constraint_property == "Length":
            # Generate packet data satisfying the constraint
            value = self.generate_string(constraint_operator, constraint_value, is_mutate=True)
        elif constraint_property == "Status":
            # Generate packet data satisfying the constraint
            if constraint_value == "SET":
                value = None
            elif constraint_value == "UNSET":
                value = self.generate_string("=", random.randint(1, 10))
            elif constraint_value == "ERROR":
                value = Mutation_Operator.radamsa_fuzz(packet_data[parameter_name])
            else:
                # Unsupported operator
                return None
        elif constraint_property == "Encoding":
            # Generate packet data satisfying the constraint
            value = Mutation_Operator.radamsa_fuzz(packet_data[parameter_name])
        # elif constraint_property == "Length-Relation":
        #     # Generate packet data satisfying the constraint
        #     if constraint_value == "SET":
        #         value = packet_data[constraint_relation_parameter] + constraint_relation_value
        #     elif constraint_value == "UNSET":
        #         value = packet_data[constraint_relation_parameter].replace(constraint_relation_value, "")
        #     else:
        #         # Unsupported operator
        #         return None
        else:
            # Unsupported operator
            return None

    def generate_string(self, operator, length, character=None, not_used_charater=None, is_mutate = False):
        if character is None:
            character = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/#$%@^&*()_+{}[]:;<>?|'
            if not_used_charater is not None:
                character = [c for c in character if c not in not_used_charater]
        if character is not None and not_used_charater is not None:
            character = [c for c in character if c not in not_used_charater]

        if is_mutate is False:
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
            elif operator == '!=':
                if length == 0:
                    return ''.join(random.choice(character) for _ in range(random.randint(1, length + 1)))
                elif length == 1:
                    return ''.join(random.choice(character) for _ in range(random.randint(0, length)))
                else:
                    return ''.join(random.choice(character) for _ in range(random.randint(1, length)))
            else:
                return "Invalid operator"
        else:
            if operator == "=":
                return ''.join(random.choice(character) for _ in range(random.randint(length + 1, length * 2)))
            elif operator == ">":
                return ''.join(random.choice(character) for _ in range(random.randint(0, length - 1)))
            elif operator == "<":
                return ''.join(random.choice(character) for _ in range(random.randint(length + 1, length * 2)))
            elif operator == ">=":
                return ''.join(random.choice(character) for _ in range(random.randint(length, length * 2)))
            elif operator == "<=":
                return ''.join(random.choice(character) for _ in range(random.randint(length + 1, length * 2)))
            elif operator == "!=":
                return ''.join(random.choice(character) for _ in range(length))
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