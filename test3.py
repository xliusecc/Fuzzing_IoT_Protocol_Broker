from mqtt_coder import publish
import binascii
import string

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

# msg_hex = binascii.hexlify(para_dict['Msg'].encode()).decode()
# msg_hex = binascii.hexlify(para_dict['Msg'].encode())
# print(msg_hex)

# print(char.ascii_letters)
pkt = publish.Publish("state_fuzz", para_dict).toString()
print(pkt)
pkt = hex_encode(pkt)
print(pkt)
# bt = bytearray.fromhex(pkt)
print(bt)