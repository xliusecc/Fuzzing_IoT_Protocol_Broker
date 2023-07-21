import select
import binascii
import socket
import time
import subprocess
from scapy.contrib import mqtt
import datetime
import random

# from libs.config import config
from libs import state_var
from libs.config import config
# from libs.mutate_space_manager import *
from libs.fuzzer_engine import MQTT_Sequence_Mutator
def goc(dic, key):
    # print("{} {}".format(dic, key))
    if key not in dic:
        dic[key] = {}
    return dic[key]


def send_and_recv(sock, raw, delay_time=2):
    time.sleep(0.2)
    try:
        sock.send(raw)
    except OSError:
        print('\033[31mOSError: [Errno 22] Invalid argument\033[0m')
        print('\033[31mError packets:\033[0m', raw)
        sock.close()
        state_var.total_protocol_error += 1
        return -1
    except ConnectionRefusedError:
        print('\033[31mCRASH!!!FOLLOWING PACKETS CAUSED CRASH!!!\033[0m')
        print(raw)
        state_var.total_protocol_error += 1
        sock.close()
        return 1
    except ConnectionResetError:
        print('\033[31mConnection closed after sending the payload\033[0m')
        state_var.total_protocol_error += 1
        sock.close()
        return -1
    except BrokenPipeError:
        print('\033[31mBrokenPipeError: [Errno 32] Broken pipe\033[0m')
        state_var.total_protocol_error += 1
        sock.close()
        return -1
    # except ValueError:
    #     print('\033[31mValueError: non-hexadecimal number found in fromhex() arg\033[0m')
    #     print('\033[31mError packets:\033[0m', raw)
    #     sock.close()

    ready = select.select([sock], [], [], delay_time)

    if ready[0]:
        state_var.dos_count = 0
        try:
            recv = sock.recv(1024)
            print('\033[32mresponse: %s\033[0m' % binascii.hexlify(recv))
            return 0
        except socket.timeout:
            print('\033[31mtime out!\033[0m')  # 会发生吗？
            state_var.total_protocol_error += 1
            sock.close()
            return -1
        except ConnectionResetError:
            print('\033[31mConnection closed after sending the payload\033[0m')
            state_var.total_protocol_error += 1
            sock.close()
            return -1
    else:
        print('\033[31mError:\t\t\tBroker was not ready for reading.Shutdown this sock\033[0m')
        state_var.total_protocol_error += 1
        state_var.dos_count += 1
        sock.close()
        return -1


def generate_pkt_sequence():
    state_trans_rate = config['Fuzzer']['State_Trans_Rate']
    init_mutate_space = ['CONNECT']

    while True:
        if random.random() < state_trans_rate:
            init_mutate_space.append(random.choice(['PUBLISH', 'SUBSCRIBE', 'UNSUBSCRIBE']))
        else:
            init_mutate_space.append('DISCONNECT')
            break

    return init_mutate_space


# def log_crash(type, start_time, crash_pkt):
#     log_crash = open(config['Fuzzer']['Crash_File'], 'a')
#     now_time = datetime.datetime.now()
#     log_crash.write('%s %s\n' % (now_time - start_time, type))
#     for i in crash_pkt:
#         log_crash.write('%s\n' % i)
#     log_crash.close()


# def log_crash(crash_pkt):
#     log_crash = open(config['Fuzzer']['Crash_File'], 'a')
#     now_time = datetime.datetime.now()
#     # log_crash.write('%s\n' % (now_time - start_time))
#     log_crash.write('%s\n' % crash_pkt)
#     log_crash.close()


def handel_crash(crash_pkt):
    proc_status = state_var.current_proc.poll()
    # print('---------------------------------------')
    # print(proc_status)
    # if proc_status == 1:
    #
    #     if state_var.fuzz_mode == 'MQTT':
    #         state_var.current_proc = start_mqtt_broker(config['Fuzzer']['MQTT_Broker_CMD'])
    #     elif state_var.fuzz_mode == 'CoAP':
    #         state_var.current_proc = start_coap_broker(config['Fuzzer']['CoAP_Broker_CMD'])
    #     elif state_var.fuzz_mode == 'AMQP':
    #         pass
    # if proc_status is not None:
    if proc_status is None:
        pass
    elif proc_status <= 0:
        print('\033[31mCRASH!!!FOLLOWING PACKETS CAUSED CRASH!!!\033[0m')
        print(crash_pkt)

        print('\033[31mlogging crash packet\033[0m')
        log_crash = open(config['Fuzzer']['Crash_File'], 'a')
        now_time = datetime.datetime.now()
        # log_crash.write('%s\n' % (now_time - state_var.start_fuzz_time).strftime('%Y-%m-%d %H:%M:%S'))
        log_crash.write('%s\n' % (now_time - state_var.start_fuzz_time))
        log_crash.write('%s\n' % crash_pkt)
        log_crash.close()

        state_var.total_crash += 1
        state_var.dos_count = 0
        if state_var.fuzz_mode == 'MQTT':
            state_var.current_proc = start_mqtt_broker(config['Fuzzer']['MQTT_Broker_CMD'])
        elif state_var.fuzz_mode == 'CoAP':
            state_var.current_proc = start_coap_broker(config['Fuzzer']['CoAP_Broker_CMD'])
        elif state_var.fuzz_mode == 'AMQP':
            pass
        return 1

    if state_var.dos_count > 15:
        print("\033[31mDOS!!!FOLLOWING PACKETS CAUSED DOS!!!\033[0m")
        print(state_var.tmp_crash_pkts)
        print('\033[31mlogging dos packet\033[0m')
        log_crash = open(config['Fuzzer']['Crash_File'], 'a')
        now_time = datetime.datetime.now()
        # log_crash.write('%s\n' % (now_time - state_var.start_fuzz_time).strftime('%Y-%m-%d %H:%M:%S'))
        log_crash.write('%s\n' % (now_time - state_var.start_fuzz_time))
        log_crash.write('%s\n' % crash_pkt)
        log_crash.close()
    return 0


def log_packets(file_point, pkt_type, pkt, status_code=1):
    if isinstance(status_code, int):
        file_point.write('%s:%s\nresponse:%d\n' % (pkt_type, pkt, status_code))
    else:
        file_point.write('%s:%s\nresponse:%s\n' % (pkt_type, pkt, status_code))


def start_mqtt_broker(broker_exe):
    try:
        proc = subprocess.Popen(broker_exe.split(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        print(proc)
        print("Waiting for broker to start")
        while True:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.connect(('127.0.0.1', 1883))
                s.close()
                print('start success')
                break
            except ConnectionRefusedError:
                time.sleep(0.1)
        return proc

    except FileNotFoundError:
        print("The mqtt broker command/location you provided does not exist.")
        exit()


def start_coap_broker(broker_exe):
    try:
        proc = subprocess.Popen(broker_exe.split(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        print(proc)
        print("Waiting for broker to start")
        while True:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.connect(('127.0.0.1', 5683))
                s.close()
                print('start success')
                break
            except ConnectionRefusedError:
                time.sleep(0.1)
        return proc

    except FileNotFoundError:
        print("The coap broker command/location you provided does not exist.")
        exit()


# def state_mutation_pkt_gen(pkt_name, properties, pkt_version):
#     if pkt_name == 'PUBLISH':
#         while True:
#             packet = Publish('state_fuzz', properties, pkt_version).toString()
#             try:
#                 pkt_bytearray = bytearray.fromhex(packet)
#                 print('fuzz_mode: state', '   Publish Pkt:', pkt_bytearray)
#                 break
#             except:
#                 packet = 'error'
#                 print('publish packet generation fail...retrying')
#     elif pkt_name == 'SUBSCRIBE':
#         while True:
#             packet = Subscribe('state_fuzz', properties, pkt_version).toString()
#             try:
#                 pkt_bytearray = bytearray.fromhex(packet)
#                 print('fuzz_mode: state', '   Subscribe Pkt:', pkt_bytearray)
#                 break
#             except:
#                 packet = 'error'
#                 print('subscribe packet generation fail...retrying')
#     elif pkt_name == 'UNSUBSCRIBE':
#         while True:
#             packet = Unsubscribe('state_fuzz', properties, pkt_version).toString()
#             try:
#                 pkt_bytearray = bytearray.fromhex(packet)
#                 print('fuzz_mode: state', '   Unsubscribe Pkt:', pkt_bytearray)
#                 break
#             except:
#                 packet = 'error'
#                 print('unsubscribe packet generation fail...retrying')
#     else:
#         exit('\033[31mstate_machine found error state!\033[0m')
#     return packet


def socket_handle(sock, pakcet_string, delay_time=2):
    time.sleep(0.2)
    raw = bytearray.fromhex(pakcet_string)
    try:
        sock.send(raw)
    except ConnectionRefusedError:
        print('\033[31mCRASH!!!FOLLOWING PACKETS CAUSED CRASH!!!\033[0m')
        print(raw)
        return 1
    except ConnectionResetError:
        print('\033[31mConnection closed after sending the payload\033[0m')
        return -1
    except BrokenPipeError:
        print('\033[31mBrokenPipeError: [Errno 32] Broken pipe\033[0m')
        return -1
    # except ValueError:
    #     print('\033[31mValueError: non-hexadecimal number found in fromhex() arg\033[0m')
    #     print('\033[31mError packets:\033[0m', raw)
    #     sock.close()

    ready = select.select([sock], [], [], delay_time)

    if ready[0]:
        try:
            recv = sock.recv(1024)
            print('\033[32mresponse: %s\033[0m' % binascii.hexlify(recv))
            return 0
        except socket.timeout:
            print('\033[31mtime out!\033[0m')  # 会发生吗？
            return -1
        except ConnectionResetError:
            print('\033[31mConnection closed after sending the payload\033[0m')
            return -1
    else:
        print('\033[31mError:\t\t\tBroker was not ready for reading.Shutdown this sock\033[0m')
        return -1


# restart_mqtt_broker('mosquitto -c /etc/mosquitto/conf.d/mos.conf')
if __name__ == '__main__':
    p = start_mqtt_broker('mosquitto -c /etc/mosquitto/conf.d/mos.conf')
    while True:
        print(p.poll())
        time.sleep(2)
