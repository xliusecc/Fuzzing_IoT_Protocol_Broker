from generators.connect import Connect
# from generators.connack import Connack
from generators.publish import Publish
# from generators.puback import Puback
# from generators.pubrec import Pubrec
# from generators.pubrel import Pubrel
# from generators.pubcomp import Pubcomp
from generators.subscribe import Subscribe
# from generators.suback import Suback
from generators.unsubscribe import Unsubscribe
# from generators.unsuback import Unsuback
# from generators.pingreq import Pingreq
# from generators.pingresp import Pingresp
# from generators.disconnect import Disconnect
# from generators.auth import Auth

from libs.gen_template import TemplateReader

from pprint import pprint
import socket
import binascii
import random
from time import *

payload = []
reader = TemplateReader()
tp = reader.readTeamplates()
pprint(tp)
# # print(type(tp))
# protocol_version = tp[(True, 'MQTTConnect')]['fields']['protolevel']

def conn_sock():
    con_packet = Connect(tp[(True, 'MQTTConnect')])
    payload.append(con_packet.toString())

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.05)
    try:
        s.connect(('127.0.0.1', 1883))
        # print(payload[0])
        # print(bytearray.fromhex(payload[0]))
        s.send(bytearray.fromhex(payload[0]))
    except ConnectionRefusedError:
        pass

    recv = b''
    try:
        recv = s.recv(1024)
        print('response: %s' % binascii.hexlify(recv))
    except socket.timeout:
        print("time out!")
    except ConnectionResetError:
        print('Connection closed after sending the payload')

def pub_sock():
    pub_packet = Publish(tp[(True, 'MQTTPublish')], protocol_version)
    payload.append(pub_packet.toString())

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.05)
    try:
        s.connect(('127.0.0.1', 1883))
        # print(payload[0])
        # print(bytearray.fromhex(payload[0]))
        s.send(bytearray.fromhex(payload[1]))
    except ConnectionRefusedError:
        pass

    recv = b''
    try:
        recv = s.recv(1024)
        print('response: %s' % binascii.hexlify(recv))
    except socket.timeout:
        print("time out!")
    except ConnectionResetError:
        print('Connection closed after sending the payload')
#conn_sock()
#pub_sock()
#print("%.2x" % 0x11)

def fuzz_schedule():

    #设定调度方案
    fuzz_mode_tuple = ('sequence', 'connect')
    fuzz_mode = random.choice(fuzz_mode_tuple)
    support_ptk_tuple = ('MQTTPublish', 'MQTTSubscribe', 'MQTTUnsubscribe')
    fuzz_pkt_set = set()

    #获取模板数据包列表
    reader = TemplateReader()
    tp = reader.readTeamplates()
    pprint(tp)
    print(tp.keys())

    for pkt_name in tp.keys():
        if pkt_name[1] in support_ptk_tuple:
            fuzz_pkt_set.add(pkt_name[1])

    while True:
        schedule_mode = random.choice(fuzz_mode_tuple)
        if schedule_mode == "sequence":
            connect_fuzz(tp)
            sleep(0.3)
        if schedule_mode == "connect":
            pass

def connect_fuzz(template):
    fuzz_mode = random.choice(('random_connect_fuzz', 'gen_connect_fuzz'))
    print(fuzz_mode)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.05)
    packet = Connect(fuzz_mode, template[(True, 'MQTTConnect')], 5).toString()
    try:
        s.connect(('127.0.0.1', 1883))
        # print(payload[0])
        # print(bytearray.fromhex(payload[0]))
        s.send(bytearray.fromhex(packet))
    except ConnectionRefusedError:
        pass

    recv = b''
    try:
        recv = s.recv(1024)
        print('response: %s' % binascii.hexlify(recv))
    except socket.timeout:
        print("time out!")
    except ConnectionResetError:
        print('Connection closed after sending the payload')
    
    s.close()

def sequence_fuzz(template, ptk_tuple):

    sequence_len = random.randint(1,10)

    pkt_level = random.choice(template[(True, 'MQTTConnect')]['fields']['protocolevel']['values'])

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.05)

    packet = Connect('sequence', template[(True, 'MQTTConnect')], pkt_level).toString()
    try:
        s.connect(('127.0.0.1', 1883))
        # print(payload[0])
        # print(bytearray.fromhex(payload[0]))
        s.send(bytearray.fromhex(packet))
    except ConnectionRefusedError:
        pass
    recv = b''
    try:
        recv = s.recv(1024)
        print('response: %s' % binascii.hexlify(recv))
    except socket.timeout:
        print("time out!")
    except ConnectionResetError:
        print('Connection closed after sending the payload')
           
    for send_count in range(sequence_len):
        pkt_name = random.choice(ptk_tuple)

        if pkt_name == 'MQTTPublish':
            fuzz_mode = random.choice(('radamsa_fuzz', 'str_copy_fuzz', 'gen_topic_critical_bytes'))
            packet = Publish(fuzz_mode, template[(True, pkt_name)], pkt_level).toString()
        if pkt_name == 'MQTTSubscribe':
            fuzz_mode = random.choice(('radamsa_fuzz', 'str_copy_fuzz', 'gen_topic_critical_bytes'))
            packet = Subscribe(fuzz_mode, template[(True, pkt_name)], pkt_level).toString()
        if pkt_name == 'MQTTUnsubscribe':
            fuzz_mode = random.choice(('radamsa_fuzz', 'str_copy_fuzz', 'gen_topic_critical_bytes'))
            packet = Unsubscribe(fuzz_mode, template[(True, pkt_name)], pkt_level).toString()

        s.send(bytearray.fromhex(packet))

        recv = b''

        try:
            recv = s.recv(1024)
            print('response: %s' % binascii.hexlify(recv))
        except socket.timeout:
            print("time out!")
        except ConnectionResetError:
            print('Connection closed after sending the payload')
    
    s.close()    

#connect_fuzz(tp)

    

#fuzz_schedule()