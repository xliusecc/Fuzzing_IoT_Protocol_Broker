from mqtt_coder import publish, connect
import binascii
import string
import random

def hex_encode(pkt):
    hex_bytes = bytearray()
    for char in pkt:
        if char.isdigit() or char in string.ascii_letters:
            hex_bytes.extend(char.encode())
        else:
            hex_bytes.extend(char.encode('utf-8').hex().encode())
    return hex_bytes

para_dict = {
    'Msg': 'gdr3245|&@%$',
    'Topic': 'my_topic',
    'Qos': 2,
    'Retain': 0,
    'Dup': 0,
    'Packet_Identifier': 1234,
    'User_Property': {'key1': 'value1', 'key2': 'value2'},
    'Index': 0
}

connect_para = {
    "UsernameFlag": 1,
    "PasswordFlag": 1,
    "WillretainFlag": 0,
    "WillFlag": 0,
    "CleanStart": 1,
    "Reserved": 0,
    "ClientId": "my_client_id",
    "Username": "test1",
    "Password": "testpassword",
    "WillTopic": "",
    "WillPayload": "",
    "Willqos": 0
}

# # msg_hex = binascii.hexlify(para_dict['Msg'].encode()).decode()
# # msg_hex = binascii.hexlify(para_dict['Msg'].encode())
# # print(msg_hex)
#
# # print(char.ascii_letters)
# # pkt = publish.Publish("state_fuzz", para_dict, 5).toString()
# pkt = connect.Connect("state_fuzz", connect_para, 5).toString()
# print(pkt)
# print(type(pkt))
# # pkt = hex_encode(pkt)
# # print(pkt)
#
# # bt = bytes.fromhex(pkt)
# # pkt = "105c00084d51545405c2bd6e0000186d795f636c69656e745f6964000a746573743100187465737470617373776f7264"
# # bt = binascii.unhexlify(pkt + '0' if len(pkt) % 2!= 0 else '')
# bt = binascii.unhexlify(pkt)
# print(bt)
#
# # symbol = '/*-'
# # symbol = para_dict["Msg"]
# # hex_string = ''.join(f'{ord(c):02X}' for c in symbol)
# # print(hex_string)  # Output: 2F2A2D
#
# # byte_array = bytearray.fromhex(hex_string)
# # print(byte_array)  # Output: bytearray(b'/*-')

response_raw = b''
print(response_raw == b"")
print(response_raw.startswith(b''))

# hex_str = '00'
# # trans to int
# int_num = int(hex_str, 16)
# print(int_num)
# print(str(int_num))
#
# print(float())

# print(int("3455g4bzd3r4g4zd4", 16))

def generate_random_dict(num_dicts, num_keys, key_length, value_range):
    return [
        {''.join(random.choices(string.ascii_letters, k=key_length)): random.randint(*value_range) for _ in range(num_keys)}
        for _ in range(num_dicts)
    ]

print(generate_random_dict(5, 3, 5, (1, 100)))

def generate_random_num():
    return random.choice([random.randint(0,10),
                          random.randint(10, 100),
                          random.randint(100, 1000),
                          random.randint(1000, 10000),
                          random.randint(10000, 100000)])

num_dicts = 5
num_keys = 3
key_length = 5
value_range = (1, 100)
print({''.join(random.choices(string.ascii_letters+string.whitespace+string.digits+string.punctuation, k=generate_random_num())):
           ''.join(random.choices(string.ascii_letters+string.whitespace+string.digits+string.punctuation, k=generate_random_num()))
       for _ in range(generate_random_num())})

