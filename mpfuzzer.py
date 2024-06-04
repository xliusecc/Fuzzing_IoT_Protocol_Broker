from libs.utils import *
from libs.config import config
from libs.fuzzer_engine import *
import socket
import random
from time import *
import datetime
import pydot

global length_error
mqtt_broker_cmd = config['Fuzzer']['MQTT_Broker_CMD']
coap_broker_cmd = config['Fuzzer']['CoAP_Broker_CMD']


def interaction_compliance_fuzzer():

    # query大模型，获得转换结果 -> PC/PSC
    # 转换结果合规性判断 -> 正确PC/PSC
    # 构建模型
        # 基本模型构建
            # 边：正常交互
            # 节点：数据包。包含合规的数据包参数。以及每个参数的约束。
        # 模型拓展
            # Spec边：Spec强调的必须遵守的边。每一组Spec在模型上有唯一编号的边连接。
                # C -> S 包含了Fuzzer必须的遵守的参数规则
                # S -> C 包含了Broker预期返回结果
            
    # 读取模型，获取基本合规序列  -> 生成一个种子
        # Auth阶段开始，Disconnect阶段结束，中间概率指导的填充 -> 生成模板组合
        # 在阶段内部，选择是否进行序列变异，如果进行序列变异，则选择模型拓展阶段引入的边【规范引导的序列变异】
        # 对于不序列变异的阶段，遍历生成的整个模型
        # 生成数据包时，结合语料库和生成器

    # 参数变异：选择被变异的参数，基于随机算子和规范引导的算子进行变异
    
    # 测试调度
        # 对于规范引导的变异，每一次发送数据包后解析response，判断合规性。
        # 对于随机变异，每一次发送数据包后记录response，通过优化算法评估参数价值



    # 部分开发原则：
        # 优先基于PacketInfo的Qos而不是外部的Qos
    pass


def mqtt_state_fuzzer(mqtt_state_machine, state_trans_rate, sequence_mutation_rate):
    new_mqtt_space_manager = generate_mqtt_sequence(mqtt_state_machine, state_trans_rate, sequence_mutation_rate)
    # print('new_mqtt_sequence', new_mqtt_sequence)
    current_mqtt_space_manager = get_mutate_space(new_mqtt_space_manager)
    # print('current_mqtt_sequence', current_mqtt_sequence)
    # print('state_var', state_var.mqtt_global_mutate_space)
    current_mqtt_space_manager.select_packet()

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.1)

    try:
        s.connect((current_mqtt_space_manager.mutate_space[0].protocol_host, current_mqtt_space_manager.mutate_space[0].protocol_port))
    except ConnectionRefusedError:
        print('socket connect fail...retrying')

    pkt_index = 1
    # print(current_mqtt_space_manager.msm_token)
    # print(len(current_mqtt_space_manager.mutate_space))
    if state_var.dos_count == 0:
        state_var.tmp_crash_pkts = ''
    for mutate_space_pkt in current_mqtt_space_manager.mutate_space:
        break_flag = False
        while True:
            # 先选择mutator，得到变异后的参数字典
            if mutate_space_pkt.mutated_state == 1:
                if mutate_space_pkt.ms_name in ['PUBLISH', 'SUBSCRIBE', 'UNSUBSCRIBE']:
                    tmp_paras = mutate_space_pkt.ms_parameters_energy
                    mutated_para = mutate_space_pkt.select_parameter()
                    mutated_value = MQTT_Mutator().select_mutator(mutated_para, tmp_paras[mutated_para])
                    tmp_paras[mutated_para] = mutated_value
                    # 然后根据参数字典生成packet
                    try:
                        current_pkt = mutate_space_pkt.transfor_to_packet(tmp_paras)   # 生成16进制
                    except:
                        break
                else:
                    if random.random() > 0.5:
                        try:
                            current_pkt = mutate_space_pkt.transfor_to_packet()
                        except:
                            break
                    else:
                        try:
                            current_pkt = MQTT_Mutator().pkt_mutate(bytearray.fromhex(mutate_space_pkt.transfor_to_packet()))
                        except:
                            break
            else:
                try:
                    current_pkt = mutate_space_pkt.transfor_to_packet()
                except:
                    break
            try:
                if isinstance(current_pkt, bytearray):
                    pkt_bytearray = current_pkt
                else:
                    pkt_bytearray = bytearray.fromhex(current_pkt)    # 生成bytearray
                state_var.tmp_crash_pkts += (current_pkt + '\n')
                print('fuzz_mode: state   ', mutate_space_pkt.ms_name, '   ', pkt_index, '   Pkt:', pkt_bytearray)
                status_code = send_and_recv(s, pkt_bytearray, delay_time=0.3)
                crash_state = handel_crash(state_var.tmp_crash_pkts)
                if status_code == 1 or status_code == -1 or crash_state == 1:
                    break_flag = True
                pkt_index += 1
                break
            except:
                print('packet generation fail...retrying')
        mutate_space_pkt.mutated_state = 0

        if break_flag:
            # break_flag = False
            break


def mqtt_connect_fuzzer():
    mqtt_connect_mutator = MQTT_Connect_Mutator(MQTT_Mutate_Space('CONNECT'))
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.1)
    try:
        s.connect((mqtt_connect_mutator.connect_mutate_space.protocol_host,
                   mqtt_connect_mutator.connect_mutate_space.protocol_port))
    except ConnectionRefusedError:
        print('socket connect fail...retrying')

    state_var.tmp_crash_pkts = ''

    try:
        mqtt_connect_mutator.select_mutate_parameters()
        pkt = generate_mqtt_connect_mutator_pkt(mqtt_connect_mutator.connect_mutate_space.ms_parameters_energy)
        pkt_bytearray = bytearray.fromhex(pkt)
        print('fuzz_mode: mqtt connect', '   ', '   Pkt:', pkt_bytearray)
        sock_status = send_and_recv(s, pkt_bytearray, delay_time=0.3)
        if sock_status == 0:
            return
        status_code = handel_crash(pkt_bytearray)
        # if status_code == 1:
        #     print('crash happend')
        #     sleep(2)
    except:
        print('connect packet generation fail...')


def coap_fuzzer():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.1)
    coap_mt = CoAP_Mutate_Space(random.choice(('OBSERVE', 'PUT')))
    coap_mutator = CoAP_Mutator(coap_mt)

    try:
        s.connect((coap_mt.protocol_host,
                   coap_mt.protocol_port))
    except ConnectionRefusedError:
        print('socket connect fail...retrying')
    state_var.coap_crash_mutate_space = ''

    # try:
    # pkt = coap_mt.transfor_to_packet()
    pkt_bytearray = coap_mutator.coap_fuzz_schedule()
    # coap_mutator.select_mutate_parameters()
    # pkt = generate_coap_mutator_pkt(coap_mutator.connect_mutate_space.packet_parameters)
    # pkt_bytearray = bytearray.fromhex(pkt)
    print('fuzz_mode: coap', '   ', '   Pkt:', pkt_bytearray)
    sock_status = send_and_recv(s, pkt_bytearray, delay_time=0.3)
    if sock_status == 0:
        return
    status_code = handel_crash(pkt_bytearray)
    # if status_code == 1:
    #     print('crash happend')
    #     sleep(2)
    # except:
    #     print('coap packet generation fail...')


def reproduce_subscribe_topic_crash():
    mqtt_connect_mutator = MQTT_Connect_Mutator(MQTT_Mutate_Space('CONNECT'))

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.1)
    try:
        s.connect((mqtt_connect_mutator.connect_mutate_space.protocol_host,
                   mqtt_connect_mutator.connect_mutate_space.protocol_port))
    except ConnectionRefusedError:
        print('socket connect fail...retrying')
    sequence = generate_custom_mqtt_sequence()
    for mt in sequence.mutate_space:
        pkt = mt_to_pkt(mt)
        pkt_bytearray = bytearray.fromhex(pkt)
        print('fuzz_mode: state', '  Pkt:', pkt_bytearray)
        send_and_recv(s, pkt_bytearray, delay_time=0.3)
        # if status_code != 0:
        status_code = handel_crash(pkt_bytearray)
        if status_code == 1:
            print('crash happend')
            sleep(2)
            break


def reproduce_coap_from_log():
    # 打开crash.log文件,读取其中的内容
    with open('./data/crash.log', 'r') as f:
        crash_log = f.read()

    # 逐行判断crash_log的内容，如果是bytearray则保留下来，否则跳过
    for line in crash_log.split('\n'):
        if len(line) > 0:
            if line[0] == 'b':
                pkt_bytearray = eval(line)
                print('fuzz_mode: coap', '   ', '   Pkt:', pkt_bytearray)

                state_var.current_proc = start_coap_broker(coap_broker_cmd)
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(0.1)
                try:
                    s.connect(('127.0.0.1', 5683))
                except ConnectionRefusedError:
                    print('socket connect fail...retrying')

                send_and_recv(s, pkt_bytearray, delay_time=0.3)
                status_code = handel_crash(pkt_bytearray)
                state_var.current_proc.kill()
                sleep(10)
                # if status_code == 1:
                #     print('crash happend')
                #     sleep(2)
                #     break


def mqtt_fuzz():
    state_var.fuzz_mode = 'MQTT'
    state_var.current_proc = start_mqtt_broker(mqtt_broker_cmd)
    state_var.start_fuzz_time = datetime.datetime.now()
    state_var.mqtt_global_mutate_space = []

    mqtt_state_machine = pydot.graph_from_dot_file(config['Fuzzer']['State_Machine'])[0]
    state_trans_rate = config['Fuzzer']['State_Trans_Rate']
    sequence_mutation_rate = config['Fuzzer']['Sequence_Mutation_Ratio']

    fuzz_round_num = 0

    while True:
        fuzz_round_num += 1
        print('\033[33mthis is the \033[0m', fuzz_round_num, '\033[33m fuzzing\033[0m')
        print('\033[33mtotal protocol error: \033[0m', state_var.total_protocol_error)
        print('\033[33mtotal crashes: \033[0m', state_var.total_crash)
        print('\033[33mtotal dos: \033[0m', state_var.total_dos)
        print('\033[33mtotal mutate space: \033[0m', len(state_var.mqtt_global_mutate_space))
        fuzz_mode = random.choice(('connect', 'state', 'state', 'state', 'state'))
        if fuzz_mode == 'connect':
            mqtt_connect_fuzzer()
        else:
            mqtt_state_fuzzer(mqtt_state_machine, state_trans_rate, sequence_mutation_rate)


def coap_fuzz():
    state_var.fuzz_mode = 'CoAP'
    state_var.current_proc = start_mqtt_broker(coap_broker_cmd)
    state_var.start_fuzz_time = datetime.datetime.now()
    state_var.coap_global_mutate_space = [Mutate_Space_Manager([CoAP_Mutate_Space('')])]

    fuzz_round_num = 0

    while True:
        fuzz_round_num += 1
        print('\033[33mthis is the \033[0m', fuzz_round_num, '\033[33m fuzzing\033[0m')
        print('\033[33mtotal protocol error: \033[0m', state_var.total_protocol_error)
        print('\033[33mtotal crashes: \033[0m', state_var.total_crash)
        print('\033[33mtotal mutate space: \033[0m', len(state_var.mqtt_global_mutate_space))
        coap_fuzzer()


# fuzz_schedule()
# state_guided_fuzz()
# s = State_Info_Reader()
# properties = s.read_mpinspector_yaml()
# pkt_version = properties['mqttVersion']
# state_mutation_pkt_gen('UNSUBSCRIBE', properties, pkt_version)

if __name__ == '__main__':
    # state_var.current_proc = start_mqtt_broker(broker_location)
    # # while True:
    # #     mqtt_connect_fuzzer()
    # while True:
    #     reproduce_subscribe_topic_crash()
    #     sleep(2)
    mqtt_fuzz()
    # coap_fuzz()
    # reproduce_coap_from_log()
