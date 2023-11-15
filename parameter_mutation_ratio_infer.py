from libs.utils import *
from libs.config import config
from libs.fuzzer_engine import *

import socket

def mqtt_packet_parameter_ratio_infer(parameter_mutate_times = 500):
    for pkt_type in ['PUBLISH', 'SUBSCRIBE', 'UNSUBSCRIBE']:
        print('testing packet type : ', pkt_type)
        # connect_mutation_space = MQTT_Mutate_Space('CONNECT')
        packet_mutation_space = MQTT_Mutate_Space(pkt_type)
        parameter_keys = packet_mutation_space.packet_parameters.keys()
        while True:
            for key in parameter_keys:
                parameters = packet_mutation_space.packet_parameters
                original_value = packet_mutation_space.packet_parameters[key]
                for i in range(parameter_mutate_times):
                    print('testing pkt: ', pkt_type, '    testing parameter : ', key, '   mutate times : ', i)
                    pkt_error_flag = False
                    if isinstance(original_value, int):
                        mutated_value = MQTT_Parameter_Infer_Mutator().num_fuzz(original_value)
                    else:
                        mutated_value = MQTT_Parameter_Infer_Mutator().radamsa_fuzz(original_value)
                    parameters.update({key: mutated_value})
                    # 基于parameters生成packet数据包
                    try:
                        current_pkt = packet_mutation_space.transfor_to_packet(parameters)
                    except:
                        pkt_error_flag = True
                        raw = 'transfor_error'

                    if not pkt_error_flag:
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(0.1)
                        s.connect(('127.0.0.1', 1883))
                        # 生成connect数据包
                        connect_packet = MQTT_Mutate_Space('CONNECT').transfor_to_packet()
                        connect_status = send_and_recv(s, bytearray.fromhex(connect_packet), delay_time=0.3)
                        try:
                            under_tested_packet = packet_mutation_space.transfor_to_packet(parameters)
                        except:
                            continue

                        try:
                            raw = bytearray.fromhex(under_tested_packet)
                        except:
                            raw = 'bytearray_error'

                        if raw != 'bytearray_error':
                            response = send_and_ret_response(s, raw, 0.3)
                            response_to_csv(key, original_value, mutated_value, raw, response)
                        else:
                            response_to_csv(key, original_value, mutated_value, raw, 'N/A')

                packet_mutation_space.packet_parameters[key] = original_value
            break


if __name__ == '__main__':
    state_var.current_proc = start_mqtt_broker(config['Fuzzer']['MQTT_Broker_CMD'])
    mqtt_packet_parameter_ratio_infer()



