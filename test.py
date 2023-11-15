import random
import binascii
from subprocess import Popen, PIPE, STDOUT
from pprint import pprint
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
# from src.scapy.scapy.contrib.mqtt import *
from scapy.contrib.mqtt5 import *
# import pyradamsa
from libs.state_var import *
from pprint import pprint
import socket
import signal
import select
import eventlet
from time import *
from scapy.all import *

mqtt_data = "104400044d51545404d68fb6000566616b653100112f646576696365732f6d652f737461746500096920616d207465737400057465737431000c7465737470617373776f7264"
# mqtt_data = "104400044d51545404d68fb6000566616b653100112f646576696365732f6d652f737461746500096920616d207465737400057465737431000c7465737470617373776f72648217956000122f646576696365732f6d652f636f6e66696701"
# # 将十六进制字符串转换为二进制数据
# mqtt_binary = bytes.fromhex(mqtt_data)
#
# # 创建pcap数据包
# packet = Ether() / IP() / TCP(sport=1883, dport=12345, flags="P") / Raw(load=mqtt_binary)
#
# # 写入pcap文件
# wrpcap("mqtt_data.pcap", packet, append=False)
#
# print("MQTT数据包已写入mqtt_data.pcap文件")

# mqtt_data = bytes.fromhex("101a00044d515454040200c8000a00086d79436c69656e746964000a4d51545420536572766572000300000a000800060000003c")
mqtt_data = "10a00100044d51545405c63b4525119f9a064c213359228b1d26000938664e4a48374936320007484a775578754c27aad25ac100185a61513042615542576d51674c6756445039514b6a63734b210300023869080019766c416e374a6a33794c63336c38454c384744726c594a66620004624c734a00156a33647444316c6767484178547835494431724a3100094d4a653861694e3465000a5151506478594d434873"

# 将十六进制字符串转换为二进制数据
mqtt_binary = bytes.fromhex(mqtt_data)

# 创建pcap数据包
packet = Ether() / IP() / TCP(sport=1883, dport=12345, flags="P") / Raw(load=mqtt_binary)

# 写入pcap文件
wrpcap("mqtt_data.pcap", packet, append=False)

mqtt_data = bytes.fromhex(mqtt_data)
# 解析MQTT数据包
packet = MQTT(mqtt_data)

print(packet)
if packet.type == 1:  # CONNECT
    connect_packet = packet.payload
    # pprint(connect_packet.fields)
    for i in connect_packet.fields:
        if i == "properties":
            for j in connect_packet.fields[i]:
                print('---------')
                print(j.fields["propid"])
                print(j.fields["propvalue"].value)
                print('---------')
        # print(i, ":", connect_packet.fields[i])
        # print(type(i))
        # print(i.value)

    print("Client ID:", connect_packet.clientId)
    print("Username:", connect_packet.username)
    print("Password:", connect_packet.password)
    # print("Propertys:", connect_packet.properties[0])
elif packet.type == 3:  # PUBLISH
    publish_packet = packet.payload
    print(publish_packet)
    print("Topic Name:", publish_packet.topic)
    print("Message:", publish_packet.value)
elif packet.type == 8:  # SUBSCRIBE
    subscribe_packet = MQTTSubscribe(packet.payload)
    print("Topics:", subscribe_packet.topics)
elif packet.type == 10:  # UNSUBSCRIBE
    unsubscribe_packet = MQTTUnsubscribe(packet.payload)
    print("Topics:", unsubscribe_packet.topics)
