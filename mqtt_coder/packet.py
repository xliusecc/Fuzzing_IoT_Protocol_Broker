import socket
import string
import random
import math
import time
from mqtt_coder import global_var

class Packet:
    MAX_TWO_BYTE_LENGTH = 0xffff

    def __init__(self):
        self.payload = []

    def toList(self):
        l = []
        for p in self.payload:
            for n in p:
                if type(n) == list:
                    for x in n:
                        l.append(x)
                else:
                    l.append(n)
        return l
        
    def toString(self):
        return "".join(self.toList())

    def getByteLength(self):
        lenFloat = len(self.toString()) / 2
        try:
            assert math.ceil(lenFloat) == math.floor(lenFloat)
        except:
            global_var.length_error = 1
        return int(lenFloat)

    # def getByteLength(self):
    #     byte_length = len(self.toString().encode('utf-8'))
    #     return byte_length

    def toVariableByte(self, byteString):
        varByte = ""
        byteInt = int(byteString, 16)
        while True:
            encoded = int(byteInt % 128)
            byteInt = int(byteInt / 128)
            if byteInt > 0:
                encoded = encoded | 128

            varByte += "%.2x" % encoded
            if byteInt <= 0:
                break

        return varByte

    # Calculate the length of the payload and add it to the beginning 
    # of the payload.
    def prependPayloadLength(self):
        payload_length = self.toVariableByte("%x" % (self.getByteLength()))
        self.payload.insert(0, payload_length)

    def getAlphanumHexString(self, stringLength, userstring = None):
        if userstring is not None:
            if isinstance(userstring, bytes):
                encoded = userstring
            else:
                encoded = str(userstring).encode("utf-8", errors="surrogatepass")
            return ["%.2x" % byte for byte in encoded]
        # if userstring is not None:
        #     return [f"{b:02x}" for b in userstring.encode("utf-8")]
        # if userstring is not None:
        #     encoded_string = userstring.encode('utf-8')
        #     return ["%.2x" % byte for byte in encoded_string]

        alphanum = string.ascii_letters + string.digits
        return ["%.2x" % ord(random.choice(alphanum)) for i in range(stringLength)]

    def encodeTwoByteLength(self, actual_length):
        """Encode a two-byte MQTT length without dropping fuzz payload bytes.

        Values above the protocol maximum are intentional malformed cases.
        Saturating the declared length keeps the wire stream byte-aligned and
        exposes the full payload to the broker; the old ``%.4x`` formatting
        emitted a five-digit hex fragment and corrupted every following byte.
        """
        return "{:04x}".format(min(max(0, int(actual_length)), self.MAX_TWO_BYTE_LENGTH))

    # identifier: a 1-byte integer (may be null)
    # stringLength: a 2-byte integer
    # userstring: an optional user-defined string. If not defined, the string is random.
    # Return: an encoding in the format [ID, Len, String] or [Len, String]
    def toEncodedString(self, identifier, stringLength, userstring=None, declaredLength=None):
        if userstring is None:
            userstring = self.getAlphanumHexString(stringLength)
        else:
            userstring = self.getAlphanumHexString(stringLength, userstring)
        encoded_length = len(userstring) if declaredLength is None else declaredLength
        if identifier is None:
            return [self.encodeTwoByteLength(encoded_length), userstring]
        return ["%.2x" % identifier, self.encodeTwoByteLength(encoded_length), userstring]
    # def toEncodedString(self, identifier, stringLength, userstring=None):
    #     if userstring is None:
    #         userstring = self.getAlphanumHexString(stringLength)
    #     else:
    #         userstring = self.getAlphanumHexString(stringLength, userstring)
    #     userstring_str = "".join(userstring)  # Join the list of hexadecimal strings into a single string
    #     if identifier is None:
    #         return ["%.4x" % len(userstring_str), userstring_str]
    #     return ["%.2x" % identifier, "%.4x" % len(userstring_str), userstring_str]

    # identifier: a 1-byte integer
    # string1Length/string2Length: 2-byte integers
    # Return: an encoding in the format [ID, Len1, String1, Len2, String2]
    def toEncodedStringPair(self, identifier, string1Length, string2Length):
        return ["%.2x" % identifier, self.encodeTwoByteLength(string1Length), self.getAlphanumHexString(string1Length), self.encodeTwoByteLength(string2Length), self.getAlphanumHexString(string2Length)]

    def toEncode_String_Pair_with_Value(self, identifier, string1Length, string1value, string2Length, string2value):
        string1 = self.getAlphanumHexString(string1Length, string1value)
        string2 = self.getAlphanumHexString(string2Length, string2value)
        return ["%.2x" % identifier, self.encodeTwoByteLength(len(string1)), string1,
                self.encodeTwoByteLength(len(string2)), string2]

    # identifier: a 1-byte integer (may be null)
    # byteLength: a 2-byte integer
    # omitLength: bool, means the byte length field is excluded
    # maxBits: an integer in the range [0-8]. Dictates the max number of 1-bits per byte.
    # minBits: an integer in the range [0-255]. Dictates the maximum possible size per byte.
    # Return: a binary encoding in one of the following formats:
    #   - [ID, Len, Bytes]
    #   - [ID, Bytes]
    #   - [Len, Bytes]
    #   - [Bytes]
    def toBinaryData(self, identifier, byteLength, omitLength = False, maxBits = 8, minValue = 0):
        
        if identifier is None:
            fullData = [self.encodeTwoByteLength(byteLength), ["%.2x" % max(minValue, random.getrandbits(maxBits)) for i in range(byteLength)]]
            if omitLength:
                return fullData[1]
            else:
                return fullData
        else:
            fullData = ["%.2x" % identifier, self.encodeTwoByteLength(byteLength), ["%.2x" % max(minValue, random.getrandbits(maxBits)) for i in range(byteLength)]]
            if omitLength:
                return [fullData[0], fullData[2]]
            else:
                return fullData

    def fromValuetoBinaryData(self, identifier, byteLength, omitLength=False, value=None):
        if isinstance(value, int):
            max_value = (1 << (8 * max(1, byteLength))) - 1
            value = max(0, min(value, max_value))
            byte_data = list(value.to_bytes(max(1, byteLength), byteorder="big"))
        elif isinstance(value, str):
            # Binary MQTT properties are frequently represented in the JSON
            # constraints as short hexadecimal strings.  Interpret exact-size
            # hex strings as bytes; otherwise fall back to bounded ASCII bytes.
            stripped = value[2:] if value.startswith(("0x", "0X")) else value
            if len(stripped) == byteLength * 2 and all(c in string.hexdigits for c in stripped):
                byte_data = list(bytes.fromhex(stripped))
            else:
                byte_data = [ord(char) & 0xff for char in value.encode("ascii", errors="ignore").decode("ascii")]
                if len(byte_data) < byteLength:
                    byte_data = ([0] * (byteLength - len(byte_data))) + byte_data
                elif len(byte_data) > byteLength:
                    byte_data = byte_data[-byteLength:]
        else:
            raise ValueError("Value must be an integer or a string.")

        if identifier is None:
            fullData = [self.encodeTwoByteLength(byteLength), ["%.2x" % byte for byte in byte_data]]
            if omitLength:
                return fullData[1]
            else:
                return fullData
        else:
            fullData = ["%.2x" % identifier, self.encodeTwoByteLength(byteLength), ["%.2x" % byte for byte in byte_data]]
            if omitLength:
                return [fullData[0], fullData[2]]
            else:
                return fullData

    # Append the payload with newPacket 50% of the time
    def appendPayloadRandomly(self, newPacket):
        if random.getrandbits(1) == 0:
            self.payload.append(newPacket)

    def match_property_code(self, property_dict):
        """
        property_dict: {{property_name: property_value}, {}}
        change_to: {{property_code: property_value}, {}}
        """
        # hex code
        property_hex_code_dict= {
            "Payload_Format_Indicator": 0x01,
            "Message_Expiry_Interval": 0x02,
            "Content_Type": 0x03,
            "Response_Topic": 0x08,
            "Correlation_Data": 0x09,
            "Subscription_Identifier": 0x0B,
            "Session_Expiry_Interval": 0x11,
            "Assigned_Client_Identifier": 0x12,
            "Server_Keep_Alive": 0x13,
            "Authentication_Method": 0x15,
            "Authentication_Data": 0x16,
            "Request_Problem_Information": 0x17,
            "Will_Delay_Interval": 0x18,
            "Request_Response_Information": 0x19,
            "Response_Information": 0x1A,
            "Server_Reference": 0x1C,
            "Reason_String": 0x1F,
            "Receive_Maximum": 0x21,
            "Topic_Alias_Maximum": 0x22,
            "Topic_Alias": 0x23,
            "Maximum_QoS": 0x24,
            "Retain_Available": 0x25,
            "User_Property": 0x26,
            "Maximum_Packet_Size": 0x27,
            "Wildcard_Subscription_Available": 0x28,
            "Subscription_Identifier_Available": 0x29,
            "Shared_Subscription_Available": 0x2A
        }

        for property_dict_item in property_dict:
            for property_name, property_value in property_dict_item.items():
                if property_name in property_hex_code_dict:
                    property_code = property_hex_code_dict[property_name]
                    property_dict_item[property_code] = property_value
                    del property_dict_item[property_name]
                else:
                    raise ValueError("Property name is not in the property list.")


# Send a payload to a broker.
def sendToBroker(host, port, payload, silenceError = False, killOnError = True):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.connect((host, port))
        if type(payload) == str:
            s.send(bytearray.fromhex(payload))
        else:
            s.send(payload)
    except ValueError:
        if not silenceError:
            print("ValueError caused by following payload:")
            print(payload)
        if killOnError:
            exit(0)
    except ConnectionRefusedError:
        if not silenceError:
            print("ConnectRefusedError caused by following payload:")
            print(payload)
        if killOnError:
            exit(0)
    except ConnectionResetError:
        pass
    s.close()

def packetTest(packetTypes, runs = 10, verbose = False):
    host = "127.0.0.1"
    port = 1883

    for i in range(runs):
        payload = ""
        protocol_version = random.randint(3, 5)
        for p in packetTypes:
            payload += p(protocol_version).toString()
        if verbose:
            print("Sending payload: ", payload)
        sendToBroker(host, port, payload)
        time.sleep(0.01)


def encode_value(value):
    # 将输入的整数值转换为十六进制字符串
    hex_value = format(value, 'x')

    # 确保十六进制字符串的长度是偶数，如果需要，可以在前面添加零
    if len(hex_value) % 2 != 0:
        hex_value = '0' + hex_value

    # 将十六进制字符串分割为两个字符的子字符串，并将其添加到列表中
    hex_list = [hex_value[i:i + 2] for i in range(0, len(hex_value), 2)]

    return hex_list


def decode_value(hex_list):
    # 将十六进制字符串列表连接成一个字符串
    hex_value = ''.join(hex_list)

    # 将十六进制字符串转换为整数
    value = int(hex_value, 16)

    return value

def toBinaryData(identifier, byteLength, omitLength=False, maxBits=8, minValue=0):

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

# print(toBinaryData(0x02, 4, True))
# print(encode_value(787336676))
# print(decode_value(['2e', 'ed', 'cd', 'e4']))
