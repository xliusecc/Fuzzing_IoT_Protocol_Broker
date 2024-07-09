import random

class BinaryDataGenerator:
    def __init__(self):
        pass

    def toBinaryData(self, identifier, byteLength, omitLength=False, maxBits=8, minValue=0):

        if identifier is None:
            fullData = ["%.4x" % byteLength,
                        ["%.2x" % max(minValue, random.getrandbits(maxBits)) for i in range(byteLength)]]
            if omitLength:
                return fullData[1]
            else:
                return fullData
        else:
            fullData = ["%.2x" % identifier, "%.4x" % byteLength,
                        ["%.2x" % max(minValue, random.getrandbits(maxBits)) for i in range(byteLength)]]
            if omitLength:
                return [fullData[0], fullData[2]]
            else:
                return fullData

    def toBinaryData2(self, identifier, byteLength, omitLength=False, value=None):
        if isinstance(value, int):
            byte_data = [value]
        elif isinstance(value, str):
            byte_data = [ord(char) for char in value]
        else:
            raise ValueError("Value must be an integer or a string.")

        if identifier is None:
            fullData = ["%.4x" % byteLength, ["%.2x" % byte for byte in byte_data]]
            if omitLength:
                return fullData[1]
            else:
                return fullData
        else:
            fullData = ["%.2x" % identifier, "%.4x" % byteLength, ["%.2x" % byte for byte in byte_data]]
            if omitLength:
                return [fullData[0], fullData[2]]
            else:
                return fullData

    def toBinaryData3(self, identifier, byteLength, omitLength=False, value=None):
        if value is not None:
            # 将字符串形式的value转换为整数
            int_value = int(value)
            # 生成指定长度的二进制数据
            fullData = ["%.2x" % identifier, "%.4x" % byteLength,
                        ["%.2x" % random.randint(0, int_value) for _ in range(byteLength)]]
            if omitLength:
                return [fullData[0], fullData[2]]
            else:
                return fullData
        else:
            # 如果没有指定value，则调用原来的toBinaryData函数
            return self.toBinaryData(identifier, byteLength, omitLength)

    def _int_to_hex(self, value, byteLength):
        # Convert int value to hex string, padding with leading zeros if necessary
        hex_str = "%x" % value
        if len(hex_str) > byteLength * 2:
            raise ValueError("Value too large for byteLength")
        return hex_str.zfill(byteLength * 2)

    def encode_value(self, value):
        # 将输入的整数值转换为十六进制字符串
        hex_value = format(value, 'x')

        # 确保十六进制字符串的长度是偶数，如果需要，可以在前面添加零
        if len(hex_value) % 2 != 0:
            hex_value = '0' + hex_value

        # 将十六进制字符串分割为两个字符的子字符串，并将其添加到列表中
        hex_list = [hex_value[i:i + 2] for i in range(0, len(hex_value), 2)]

        return hex_list

    def decode_value(self, hex_list):
        # 将十六进制字符串列表连接成一个字符串
        hex_value = ''.join(hex_list)

        # 将十六进制字符串转换为整数
        value = int(hex_value, 16)

        return value


# 创建一个 BinaryDataGenerator 的实例
generator = BinaryDataGenerator()

# print(generator.toBinaryData(0x17, 4, True, 8, 1))
# print(generator.toBinaryData2(0x17, 4, True, "2048"))
# print(generator.toBinaryData3(0x17, 4, True, "2048"))

print(None == 2)

# # 示例 1: 生成带有标识符和长度的二进制数据，value为整数
# identifier = 0xABCD
# byteLength = 1
# value_int = 12
# binary_data_with_id_length_and_value_int = generator.toBinaryData(identifier, byteLength, value=value_int)
# print("Binary Data with Identifier, Length, and Integer Value:")
# print(binary_data_with_id_length_and_value_int)
#
# # 示例 2: 生成带有标识符和长度的二进制数据，value为字符串
# value_str = "Hello"
# binary_data_with_id_length_and_value_str = generator.toBinaryData(identifier, byteLength, value=value_str)
# print("\nBinary Data with Identifier, Length, and String Value:")
# print(binary_data_with_id_length_and_value_str)
#
# # 示例 3: 生成不带标识符但包含长度的二进制数据，value为整数
# byteLength = 8
# value_int = 98765
# binary_data_with_length_and_value_int = generator.toBinaryData(None, byteLength, value=value_int)
# print("\nBinary Data with Length and Integer Value:")
# print(binary_data_with_length_and_value_int)
#
# # 示例 4: 生成不带标识符但包含长度的二进制数据，value为字符串
# value_str = "World"
# binary_data_with_length_and_value_str = generator.toBinaryData(None, byteLength, value=value_str)
# print("\nBinary Data with Length and String Value:")
# print(binary_data_with_length_and_value_str)
#
# # 示例 5: 生成不带长度和标识符的二进制数据，value为整数
# omitLength = True
# value_int = 54321
# binary_data_without_length_and_id_and_value_int = generator.toBinaryData(0x1234, byteLength, omitLength, value=value_int)
# print("\nBinary Data without Length, Identifier, and Integer Value:")
# print(binary_data_without_length_and_id_and_value_int)
#
# # 示例 6: 生成不带长度和标识符的二进制数据，value为字符串
# value_str = "OpenAI"
# binary_data_without_length_and_id_and_value_str = generator.toBinaryData(0x5678, byteLength, omitLength, value=value_str)
# print("\nBinary Data without Length, Identifier, and String Value:")
# print(binary_data_without_length_and_id_and_value_str)
#
# # 将生成的数据还原
# value_int_decoded = generator.decode_value(['3039'])
# print("\nDecoded Integer Value:")
# print(value_int_decoded)
#
# value_decode_2 = generator.decode_value(['48', '65', '6c', '6c', '6f'])
# print("\nDecoded String Value:")
# print(value_decode_2)
#
# value_decode_3 = generator.decode_value(['181cd'])
# print("\nDecoded Integer Value:")
# print(value_decode_3)
#
# value_decode_4 = generator.decode_value(['57', '6f', '72', '6c', '64'])
# print("\nDecoded String Value:")
# print(value_decode_4)
#
# value_decode_5 = generator.decode_value(['d431'])
# print("\nDecoded Integer Value:")
# print(value_decode_5)
#
# value_decode_6 = generator.decode_value(['4f', '70', '65', '6e', '41', '49'])
# print("\nDecoded String Value:")
# print(value_decode_6)
