import subprocess
import json
from pprint import pprint

property_code_dict = {
    "Payload_Format_Indicator": 1,
    "Message_Expiry_Interval": 2,
    "Content_Type": 3,
    "Response_Topic": 8,
    "Correlation_Data": 9,
    "Subscription_Identifier": 11,
    "Session_Expiry_Interval": 17,
    "Assigned_Client_Identifier": 18,
    "Server_Keep_Alive": 19,
    "Authentication_Method": 21,
    "Authentication_Data": 22,
    "Request_Problem_Information": 23,
    "Will_Delay_Interval": 24,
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
    "Subscription_Identifier_Available": 41,
    "Shared_Subscription_Available": 42
}


def decode_buffer(data):
    # 如果数据是字典类型
    if isinstance(data, dict):
        # 对字典中的每个键值对进行遍历
        for key, value in data.items():
            # 如果值是字典类型，并且包含键为"type"和"data"的子字典
            if isinstance(value, dict) and "type" in value and "data" in value:
                # 如果type值为"Buffer"
                if value["type"] == "Buffer":
                    # 将data中的整数列表转换为字节串，并解码为字符串
                    data[key] = bytes(value["data"]).decode("utf-8")
            # 如果值是字典类型，递归调用decode_buffer函数解码嵌套的Buffer对象
            elif isinstance(value, dict):
                decode_buffer(value)
            # 如果值是列表类型，递归调用decode_buffer函数解码列表中的Buffer对象
            elif isinstance(value, list):
                for i, item in enumerate(value):
                    if isinstance(item, dict):
                        decode_buffer(item)


def decode_mqtt_packet(hex_string=None):
    # try:
    process = subprocess.Popen(
        ['node', '../mqtt_decoder_mqttcodec/mqtt_decoder_codec.js'],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True)

    # hexString = "10fa0100044d51545405569aab5a15000c6276464247354736666575681600157a723074366c594b4f45576c3453496e4d483565541701190026001b4154746c4b7a4f6959566c72556669314f704c534170665842796a000a63636e7a594b51715033272fdf037a0001415f08000f4f58556c533879493059446c376a77090018d60eff2cdba7222fa5d048973de6c1b7c25ecaa4aaee8c2326000f5648523967754251714c3779544d43001e32383671324e6153324150787277664a4b61436e5a776d534b397a465a51001b75676436315a655a59344339696153513773724c434a5a4b546139000c634d55667a4373785538517700054c46546565"
    print(process.poll())
    # input_data = {"hexString": hex_string}
    # json_input_data = json.dumps(input_data)
    output, _ = process.communicate(input=hex_string)
    # output = process.stdout.read()
    # print("output: ", output)
    # print(type(output))
    # print("error: ", _)
    
    try:
        result = json.loads(output)
    except json.decoder.JSONDecodeError:
        return -1

    decode_buffer(result)
    return result
    # result = json.loads(output)
    # print(result)
    # return result.get('packet')
    # except Exception as e:
    #     print(f"Error decoding MQTT packet: {str(e)}")
    #     return None


if __name__ == '__main__':
    # hex_string = "104400044d51545404d6baf2000566616k653100112f646576696365732f6d652f737461746500096920616d207465737400057465737431000c7465737470617373776f7264"
    decoded_packet = decode_mqtt_packet()

    if decoded_packet:
        print("Decoded MQTT Packet:")
        pprint(decoded_packet)
    else:
        print("Failed to decode MQTT Packet")
