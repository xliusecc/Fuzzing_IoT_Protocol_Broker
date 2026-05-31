import binascii
try:
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.all import *  # noqa: F403
except ModuleNotFoundError:  # Keep offline ICM/unit tests usable without optional pcap deps.
    IP = TCP = Ether = Raw = None
    def wrpcap(*args, **kwargs):  # pragma: no cover - only used when scapy is missing
        raise RuntimeError("scapy is not installed; cannot write pcap files")
import datetime
import os
import random
import csv
import string
import json
import socket
import select
import subprocess
import time
import shlex
import signal
try:
    from libs.config import ConfigManager
except ModuleNotFoundError:  # pragma: no cover - fallback for direct script execution
    from config import ConfigManager

# from libs.config import config
from libs import state_var
# from libs.config import config
# from libs.mutate_space_manager import *
# from libs.fuzzer_engine import MQTT_Sequence_Mutator

# 获取单例实例
config_manager = ConfigManager()
# 获取配置
config = config_manager.get_config()

# def load_config(config_path='./config.json'):
#     with open(config_path) as f:
#         config = json.load(f)
#     return config
#
#
# config = load_config()


def goc(dic, key):
    # print("{} {}".format(dic, key))
    if key not in dic:
        dic[key] = {}
    return dic[key]


def save_as_pcap(raw, path, fuzz_during_time):

    os.makedirs(path, exist_ok=True)
    file_name = os.path.join(path, fuzz_during_time)

    if Ether is None or IP is None or TCP is None or Raw is None:
        with open('{}.txt'.format(file_name), 'w') as f:
            f.write(str(raw))
        return

    # 创建pcap数据包
    # mqtt_binary = bytes.fromhex(raw)
    packet = Ether() / IP() / TCP(sport=1883, dport=12345, flags="P") / Raw(load=raw)

    # 写入pcap文件
    try:
        wrpcap("{}.pcap".format(file_name), packet, append=False)
    except Exception:
        with open('{}.txt'.format(file_name), 'w') as f:
            f.write(str(raw))
        with open('{}.pcaptxt'.format(file_name), 'w') as f:
            f.write(str(packet))


def send_and_recv(sock, raw, delay_time=2):
    time.sleep(0.2)
    try:
        sock.send(raw)
    except ConnectionRefusedError:
        print('\033[31mCRASH!!!FOLLOWING PACKETS CAUSED CRASH!!!\033[0m')
        print(raw)
        # save_as_pcap(state_var.log_for_pkt, './data/log_pkt/connectionrefused/')
        # state_var.total_protocol_error += 1
        sock.close()
        return 1
    except ConnectionResetError:
        print('\033[31mConnection closed after sending the payload\033[0m')
        # save_as_pcap(state_var.log_for_pkt, './data/log_pkt/connectionreset/')
        # state_var.total_protocol_error += 1
        sock.close()
        return -1
    except BrokenPipeError:
        print('\033[31mBrokenPipeError: [Errno 32] Broken pipe\033[0m')
        # save_as_pcap(state_var.log_for_pkt, './data/log_pkt/brokenpipe/')
        # state_var.total_protocol_error += 1
        sock.close()
        return -1
    except OSError:
        print('\033[31mOSError: [Errno 22] Invalid argument\033[0m')
        print('\033[31mError packets:\033[0m', raw)
        sock.close()
        state_var.total_protocol_error += 1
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
        # except ConnectionRefusedError:
        #     # print('\033[31mCRASH!!!FOLLOWING PACKETS CAUSED CRASH!!!\033[0m')
        #     # print(raw)
        #     # save_as_pacp(state_var.log_for_pkt, './data/log_pkt/connectionrefused/')
        #     # state_var.total_protocol_error += 1
        #     sock.close()
        #     return 0
        # except ConnectionResetError:
        #     print('\033[31mConnection closed after sending the payload----\033[0m')
        #     # state_var.total_protocol_error += 1
        #     sock.close()
        #     return -1
    else:
        print('\033[31mError:\t\t\tBroker was not ready for reading.Shutdown this sock\033[0m')
        # save_as_pcap(state_var.log_for_pkt, './data/log_pkt/timeout/')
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
        # state_var.dos_count = 0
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
        state_var.total_dos += 1
        log_crash = open(config['Fuzzer']['Crash_File'], 'a')
        now_time = datetime.datetime.now()
        # log_crash.write('%s\n' % (now_time - state_var.start_fuzz_time).strftime('%Y-%m-%d %H:%M:%S'))
        log_crash.write('%s\n' % (now_time - state_var.start_fuzz_time))
        log_crash.write('%s\n' % crash_pkt)
        log_crash.close()

        state_var.dos_count = 0
        state_var.current_proc.kill()
        if state_var.fuzz_mode == 'MQTT':
            state_var.current_proc = start_mqtt_broker(config['Fuzzer']['MQTT_Broker_CMD'])
        elif state_var.fuzz_mode == 'CoAP':
            state_var.current_proc = start_coap_broker(config['Fuzzer']['CoAP_Broker_CMD'])
        elif state_var.fuzz_mode == 'AMQP':
            pass
        print('='*20)
        print(state_var.current_proc.poll())
        return 1

    return 0


def log_packets(file_path, sending_time, pkt):
    with open(file_path, 'a') as file_point:
        file_point.write('%s:%s\n' % (sending_time, pkt))
    file_point.close()


def is_tcp_port_open(host, port, timeout=0.25):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def wait_for_tcp_port(host, port, timeout=10, interval=0.2):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if is_tcp_port_open(host, port, timeout=min(interval, 0.5)):
            return True
        time.sleep(interval)
    return False


def terminate_process(proc, timeout=5):
    if proc is None:
        return
    if proc.poll() is not None:
        return
    try:
        # start_mqtt_broker starts a new process group where possible.
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.wait(timeout=timeout)
        except Exception:
            pass
    log_file = getattr(proc, "_mqspec_log_file", None)
    if log_file is not None:
        try:
            log_file.close()
        except Exception:
            pass


def start_mqtt_broker(broker_exe, log_path=None, host=None, port=None, startup_timeout=None, allow_existing=False):
    host = host or config["sut-info"].get("host", "127.0.0.1")
    port = int(port or config["sut-info"].get("port", 1883))
    startup_timeout = startup_timeout or max(10, config["time_settings"].get("broker_start_delay", 1) + 5)

    if is_tcp_port_open(host, port):
        if allow_existing:
            print(f"MQTT broker already reachable at {host}:{port}; using existing broker")
            return None
        raise RuntimeError(f"Port {host}:{port} is already in use before starting broker")

    log_file = None
    try:
        if log_path is not None:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            log_file = open(log_path, "a", buffering=1)
            stdout_target = log_file
        else:
            stdout_target = subprocess.DEVNULL

        proc = subprocess.Popen(
            shlex.split(broker_exe),
            stdout=stdout_target,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        proc._mqspec_log_file = log_file
        print(f"Started MQTT broker pid={proc.pid}: {broker_exe}")
        if not wait_for_tcp_port(host, port, timeout=startup_timeout):
            return_code = proc.poll()
            terminate_process(proc)
            raise RuntimeError(
                f"MQTT broker did not become reachable at {host}:{port} "
                f"within {startup_timeout}s (returncode={return_code})"
            )
        print(f"MQTT broker is reachable at {host}:{port}")
        return proc

    except FileNotFoundError as exc:
        if log_file is not None:
            log_file.close()
        raise RuntimeError(f"The mqtt broker command/location does not exist: {broker_exe}") from exc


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


def debug_for_constraint_gen_pkt(seed_template, json_file):
    # 将seed_template以追加写入的方式存储到json文件中
    with open(json_file, 'a') as f:
        json.dump(seed_template, f)


# ========以下代码为参数变异概率推断组件实现=========

def response_to_csv(parameter_name, parameter_value, mutated_value, pkt_raw, response_raw):
    # 将参数值分四列写入pkt_response.csv文件
    with open(config['Fuzzer']['Response_CSV'], 'a') as f:
        writer = csv.writer(f)
        writer.writerow([parameter_name, repr(parameter_value), repr(mutated_value), repr(pkt_raw), response_raw])
    f.close()


def send_and_ret_response(sock, raw, delay_time=2):
    time.sleep(0.2)
    try:
        sock.send(raw)
    except OSError:
        print('\033[31mOSError: [Errno 22] Invalid argument\033[0m')
        print('\033[31mError packets:\033[0m', raw)
        sock.close()
        state_var.total_protocol_error += 1
        return 'OSE'
    except ConnectionRefusedError:
        print('\033[31mCRASH!!!FOLLOWING PACKETS CAUSED CRASH!!!\033[0m')
        print(raw)
        state_var.total_protocol_error += 1
        sock.close()
        return 'CRASH'
    except ConnectionResetError:
        print('\033[31mConnection closed after sending the payload\033[0m')
        state_var.total_protocol_error += 1
        sock.close()
        return 'CCASP'
    except BrokenPipeError:
        print('\033[31mBrokenPipeError: [Errno 32] Broken pipe\033[0m')
        state_var.total_protocol_error += 1
        sock.close()
        return 'BPE'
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
            return binascii.hexlify(recv)
        except socket.timeout:
            print('\033[31mtime out!\033[0m')  # 会发生吗？
            state_var.total_protocol_error += 1
            sock.close()
            return 'TO'
        except ConnectionResetError:
            print('\033[31mConnection closed after sending the payload--\033[0m')
            state_var.total_protocol_error += 1
            sock.close()
            return 'CCASP'
    else:
        print('\033[31mError:\t\t\tBroker was not ready for reading.Shutdown this sock\033[0m')
        state_var.total_protocol_error += 1
        state_var.dos_count += 1
        sock.close()
        return 'BNR'

# ==========以下为合规性分析实验代码==========


def compliance_response_to_csv(fuzz_iter_index, pkt_raw, response_raw, csv_path):
    # 将参数值分四列写入pkt_response.csv文件
    with open(csv_path, 'a') as f:
        writer = csv.writer(f)
        writer.writerow([str(fuzz_iter_index), repr(pkt_raw), response_raw])
    f.close()


def get_seed_from_constraint(seed_list, constraint):
    seed = []
    packet_info = constraint.get("PacketInfo", {}) if isinstance(constraint, dict) else {}
    parameter_name = packet_info.get("ParameterName")
    if not parameter_name or parameter_name == "ALL":
        valid = [
            seed_json for seed_json in seed_list
            if isinstance(seed_json, dict)
            and "PacketInfo" not in seed_json
            and "Mode" not in seed_json
            and "Object" not in seed_json
        ]
        return random.choice(valid) if valid else None
    for seed_json in seed_list:
        if not isinstance(seed_json, dict) or "PacketInfo" in seed_json or "Mode" in seed_json or "Object" in seed_json:
            continue
        seed_parameter_value = seed_json.get(parameter_name)
        if seed_parameter_value is not None:
            seed.append(seed_json)
    if len(seed) == 0:
        valid = [
            seed_json for seed_json in seed_list
            if isinstance(seed_json, dict)
            and "PacketInfo" not in seed_json
            and "Mode" not in seed_json
            and "Object" not in seed_json
        ]
        return random.choice(valid) if valid else None
    return random.choice(seed)


def hex_encode(pkt):
    hex_bytes = bytearray()
    for char in pkt:
        if char.isdigit() or char in string.ascii_letters:
            hex_bytes.extend(char.encode())
        else:
            hex_bytes.extend(char.encode('utf-8').hex().encode())
    return hex_bytes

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


# restart_mqtt_broker('mosquitto -c /etc/mosquitto/conf.d/mos.conf')
if __name__ == '__main__':
    p = start_mqtt_broker('mosquitto -c /etc/mosquitto/conf.d/mos.conf')
    while True:
        print(p.poll())
        time.sleep(2)
