from subprocess import Popen, PIPE, STDOUT
import traceback
import random
import copy
import json
from libs import state_var
from libs.mutate_space_manager import CoAP_Mutate_Space, MQTT_Mutate_Space, Mutate_Space_Manager
# from libs.mutate_space_manager import MQTT_Mutate_Space, Mutate_Space_Manager
from mqtt_coder.connect import Connect
# from mqtt_coder.connack import Connack
from mqtt_coder.publish import Publish
# from mqtt_coder.puback import Puback
# from mqtt_coder.pubrec import Pubrec
# from mqtt_coder.pubrel import Pubrel
# from mqtt_coder.pubcomp import Pubcomp
from mqtt_coder.subscribe import Subscribe
# from mqtt_coder.suback import Suback
from mqtt_coder.unsubscribe import Unsubscribe
# from mqtt_coder.unsuback import Unsuback
# from mqtt_coder.pingreq import Pingreq
# from mqtt_coder.pingresp import Pingresp
from mqtt_coder.disconnect import Disconnect


# from mqtt_coder.auth import Auth
# state mode
# 1.radamsa
# 2.insert packet
# 3.数字加减
# 4.字符拼接
# 5.关键敏感字段生成
# 6.类型变异
# 7.值删除

# def radamsa_fuzz(original_str):

#     p = Popen(['radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)
#     fuzzed_str = p.communicate(input=original_str)[0]

#     return fuzzed_str


def generate_mqtt_sequence(mp_state_machine, mp_trans_rate, sequence_mutation_rate):
    # step1:设置基于状态机的状态的转换概率(作用与状态机的点)，生成短链的原始数据包。
    s1_edges = []
    live_to_live_edge = mp_state_machine.get_edge('s1', 's1')
    for edge in live_to_live_edge:
        mqtt_pkt_name = edge.obj_dict['attributes']['label'].split()[0].strip('"')
        s1_edges.append(mqtt_pkt_name)

    mqtt_sequence = [MQTT_Mutate_Space('CONNECT')]
    state_var.current_mqtt_state = 's1'
    while state_var.current_mqtt_state == 's1':
        if random.random() > float(mp_trans_rate):
            mqtt_sequence.append(MQTT_Mutate_Space('DISCONNECT'))
            state_var.current_mqtt_state = 's0'
        else:
            pkt_name = random.choice(s1_edges)
            mqtt_sequence.append(MQTT_Mutate_Space(pkt_name))

    mutated_mqtt_sequence = mutate_mqtt_sequence(mqtt_sequence, sequence_mutation_rate)
    return Mutate_Space_Manager(mutated_mqtt_sequence)


def mutate_mqtt_sequence(mqtt_sequence, sequence_mutation_rate):
    # step2:序列变异，在序列中随机选择变异位点，对序列进行变异
    seq_mutator = random.choice(('duplicate', 'pre_insert', 'post_insert'))
    mutate_pkt_index = [i for i, x in enumerate(mqtt_sequence) if random.random() < float(sequence_mutation_rate)]
    if len(mutate_pkt_index) == 0:
        return mqtt_sequence
    else:
        mutate_pkt_index = mutate_pkt_index[0]
        if seq_mutator == 'duplicate':
            mutated_mqtt_sequence = MQTT_Sequence_Mutator.duplicate_packet_fuzz(mqtt_sequence, mutate_pkt_index)
        elif seq_mutator == 'pre_insert':
            mutated_mqtt_sequence = MQTT_Sequence_Mutator.pre_insert_packet_fuzz(mqtt_sequence, mutate_pkt_index)
        elif seq_mutator == 'post_insert':
            mutated_mqtt_sequence = MQTT_Sequence_Mutator.post_insert_packet_fuzz(mqtt_sequence, mutate_pkt_index)
        else:
            mutated_mqtt_sequence = mqtt_sequence
        return mutated_mqtt_sequence


def generate_mqtt_connect_mutator_pkt(mutated_parameters):
    pkt = Connect('state_fuzz', mutated_parameters).toString()
    return pkt


def generate_custom_mqtt_sequence():
    sequence = [MQTT_Mutate_Space('CONNECT'),
                MQTT_Mutate_Space('SUBSCRIBE'),
                MQTT_Mutate_Space('DISCONNECT')]
    sequence[1].packet_parameters.update({'Topic': ('/' * 65401)})
    return Mutate_Space_Manager(sequence)


def mt_to_pkt(mt):
    if mt.ms_name == 'CONNECT':
        return Connect('state_fuzz', mt.ms_parameters_energy, mt.protocol_version).toString()
    elif mt.ms_name == 'DISCONNECT':
        return Disconnect().toString()
    elif mt.ms_name == 'PUBLISH':
        return Publish('state_fuzz', mt.ms_parameters_energy, mt.protocol_version).toString()
    elif mt.ms_name == 'SUBSCRIBE':
        return Subscribe('state_fuzz', mt.ms_parameters_energy, mt.protocol_version).toString()
    elif mt.ms_name == 'UNSUBSCRIBE':
        return Unsubscribe('state_fuzz', mt.ms_parameters_energy, mt.protocol_version).toString()
    else:
        return None


def get_mutate_space(mqtt_mutate_space_manager):
    result = is_list_contain(mqtt_mutate_space_manager, state_var.mqtt_global_mutate_space)
    if result:
        return result
    else:
        state_var.mqtt_global_mutate_space.append(mqtt_mutate_space_manager)
        # debug = state_var.mqtt_global_mutate_space
        return mqtt_mutate_space_manager


def is_list_contain(new_mutate_space_manager, total_manager):
    for manager in total_manager:
        if new_mutate_space_manager.msm_token == manager.msm_token:
            return manager
    return False


class MQTT_Mutator:
    def __init__(self):
        self.mutator_count = {'radamsa_fuzz': 4,
                              'gen_topic_critical_bytes': 1,
                              'num_mutate': 0,
                              'sequence_fuzz': 0}

    def radamsa_fuzz(self):

        p = Popen(['./radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)

        try:
            if isinstance(self.orinal_value, int):
                fuzzed_str = p.communicate(input=str(self.orinal_value).encode())[0].decode(errors='replace')
            else:
                fuzzed_str = p.communicate(input=self.orinal_value.encode())[0].decode(errors='replace')
        except UnicodeDecodeError:
            fuzzed_str = self.orinal_value

        return fuzzed_str

    def gen_topic_critical_bytes(self):
        gen_topic = ''
        critical_bytes = ['$', '#', '/', '+']
        # select_num = random.randint(1, 4)

        # gen_bytes_list = random.sample(critical_bytes, select_num)

        # for gen_bytes in gen_bytes_list:
        #     gen_num = random.randint(1000,165401)
        #     gen_topic += gen_bytes * gen_num

        gen_bytes = random.choice(critical_bytes)
        gen_num = random.randint(10000, 165400)
        gen_topic = gen_bytes * gen_num

        return gen_topic

    def num_mutate(self):
        if self.orinal_value == 0:
            fuzzed_num = random.choice((1, random.randint(0, 63355)))
        elif self.orinal_value == 1:
            fuzzed_num = random.choice((0, random.randint(0, 63355)))
        else:
            fuzzed_num = random.randint(1, 63355)
        return fuzzed_num

    def pkt_mutate(self, pkt):
        p = Popen(['./radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)
        try:
            fuzzed_pkt = p.communicate(input=pkt)[0]
        except UnicodeDecodeError:
            fuzzed_pkt = pkt
        return fuzzed_pkt

    def select_mutator(self, parameter_name, orinal_value):
        self.orinal_value = orinal_value
        if parameter_name == 'Topic':
            self.mutator_count['radamsa_fuzz'] = 1
            self.mutator_count['gen_topic_critical_bytes'] = 1
            self.mutator_count['num_mutate'] = 0
            self.mutator_count['sequence_fuzz'] = 0
        elif parameter_name == 'Msg':
            self.mutator_count['radamsa_fuzz'] = 4
            self.mutator_count['gen_topic_critical_bytes'] = 1
            self.mutator_count['num_mutate'] = 0
            self.mutator_count['sequence_fuzz'] = 0
        elif parameter_name in ['Dup', 'Qos', 'Retain', 'NoLocal', 'RetainAsPublished', 'RetainHandling', 'TopicNums']:
            self.mutator_count['radamsa_fuzz'] = 0
            self.mutator_count['gen_topic_critical_bytes'] = 0
            self.mutator_count['num_mutate'] = 1
            self.mutator_count['sequence_fuzz'] = 0
        else:
            self.mutator_count['radamsa_fuzz'] = 1
            self.mutator_count['gen_topic_critical_bytes'] = 0
            self.mutator_count['num_mutate'] = 0
            self.mutator_count['sequence_fuzz'] = 0

        select_pool = []
        mutators = self.mutator_count.keys()
        for mutator in mutators:
            for count in range(self.mutator_count[mutator]):
                select_pool.append(mutator)
        selected_mutator = random.choice(select_pool)

        if selected_mutator == 'radamsa_fuzz':
            return self.radamsa_fuzz()
        elif selected_mutator == 'gen_topic_critical_bytes':
            return self.gen_topic_critical_bytes()
        elif selected_mutator == 'num_mutate':
            return self.num_mutate()


class MQTT_Connect_Mutator:
    def __init__(self, Connect_Mutate_Space):
        self.connect_mutate_space = Connect_Mutate_Space
        self.ori_paras = Connect_Mutate_Space.ms_parameters_energy

    def select_mutate_parameters(self):
        self.connect_mutate_space.ms_parameters_energy = self.ori_paras
        mutate_type = ['auth', 'other_para', 'will_para']
        selected_mutate_type = random.choice(mutate_type)
        if selected_mutate_type == 'auth':
            self.auth_mutate()
        if selected_mutate_type == 'other_para':
            self.other_para_mutate()
        if selected_mutate_type == 'will_para':
            self.will_para_mutate()

    def auth_mutate(self):
        mutate_parameters = ['UsernameFlag', 'Username', 'Password', 'PasswordFlag']
        selected_parameters = random.sample(mutate_parameters, random.randint(1, 4))
        for selected_para in selected_parameters:
            orinal_value = self.connect_mutate_space.ms_parameters_energy[selected_para]
            if selected_para in ('UsernameFlag', 'PasswordFlag'):
                self.connect_mutate_space.ms_parameters_energy.update(
                    {selected_para: self.num_mutate(orinal_value)}
                )
            if selected_para in ('Username', 'Password'):
                self.connect_mutate_space.ms_parameters_energy.update(
                    {selected_para: self.radamsa_fuzz(orinal_value)}
                )

    def other_para_mutate(self):
        mutate_parameters = ['CleanStart', 'ClientID', 'Reserved']
        selected_parameters = random.sample(mutate_parameters, random.randint(1, 3))
        for selected_para in selected_parameters:
            orinal_value = self.connect_mutate_space.ms_parameters_energy[selected_para]
            if selected_para == 'ClientID':
                self.connect_mutate_space.ms_parameters_energy.update(
                    {selected_para: self.radamsa_fuzz(orinal_value)}
                )
            else:
                self.connect_mutate_space.ms_parameters_energy.update(
                    {selected_para: self.num_mutate(orinal_value)}
                )

    def will_para_mutate(self):
        mutate_parameters = ['WillFlag', 'Willqos', 'WillretainFlag', 'WillTopic', 'WillPayload']
        selected_parameters = random.sample(mutate_parameters, random.randint(1, 5))
        for selected_para in selected_parameters:
            original_value = self.connect_mutate_space.ms_parameters_energy[selected_para]
            if selected_para in ('WillFlag', 'Willqos', 'WillretainFlag'):
                self.connect_mutate_space.ms_parameters_energy.update(
                    {selected_para: self.num_mutate(original_value)}
                )
            else:
                self.connect_mutate_space.ms_parameters_energy.update(
                    {selected_para: self.radamsa_fuzz(original_value)}
                )

    def radamsa_fuzz(self, orinal_value):

        p = Popen(['./radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)

        try:
            fuzzed_str = p.communicate(input=orinal_value.encode())[0].decode(errors='replace')
        except UnicodeDecodeError:
            fuzzed_str = orinal_value

        return fuzzed_str

    def num_mutate(self, orinal_value):
        if orinal_value == 0:
            fuzzed_num = 1
        elif orinal_value == 1:
            fuzzed_num = 0
        else:
            fuzzed_num = random.randint(0, 63355)
        return fuzzed_num


class MQTT_Parameter_Infer_Mutator:
    @staticmethod
    def radamsa_fuzz(original_str):
        p = Popen(['./radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)

        try:
            fuzzed_str = p.communicate(input=original_str.encode())[0].decode(errors='replace')
        except UnicodeDecodeError:
            fuzzed_str = original_str

        return fuzzed_str

    @staticmethod
    def num_fuzz(original_num):
        if original_num == 0:
            fuzzed_num = random.choice((1, random.randint(0, 63355)))
        elif original_num == 1:
            fuzzed_num = random.choice((0, random.randint(0, 63355)))
        else:
            fuzzed_num = random.randint(1, 63355)
        return fuzzed_num


class CoAP_Mutator:
    def __init__(self, CoAP_Mutate_Space):
        self.mutate_space = CoAP_Mutate_Space

    def radamsa_fuzz(self, value):
        p = Popen(['./radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)
        try:
            fuzzed_str = p.communicate(input=value.encode())[0].decode(errors='replace')
        except UnicodeDecodeError:
            fuzzed_str = value

        return fuzzed_str

    def radamsa_pkt(self, pkt):
        p = Popen(['./radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)
        try:
            fuzzed_pkt = p.communicate(input=pkt)[0]
        except UnicodeDecodeError:
            fuzzed_pkt = pkt

        return fuzzed_pkt

    def url_fuzz(self, url):
        pass

    def coap_fuzz_schedule(self):
        '''
        :return: fuzzed_pkt
        '''
        # 依据概率判断参数变异还是包变异
        if random.random() > 0.8:
            keys_list = self.del_connect_info_from_parameters(self.mutate_space.ms_parameters_energy.keys())
            fuzzed_parameter = random.choice(keys_list)
            fuzzed_value = self.radamsa_fuzz(self.mutate_space.ms_parameters_energy[fuzzed_parameter])
            fuzzed_pkt = self.mutate_space.transfor_to_packet(
                self.mutate_space.ms_parameters_energy.update({fuzzed_parameter: fuzzed_value})
            )
        else:
            print('pkt fuzz')
            fuzzed_pkt = self.radamsa_pkt(self.mutate_space.transfor_to_packet())

        return fuzzed_pkt

    def del_connect_info_from_parameters(self, keys):
        keys_list = list(keys)
        for key in keys_list:
            if key in ['protocol', 'host', 'port', 'platform_name']:
                keys_list.remove(key)
        return keys_list


class MQTT_Sequence_Mutator:
    @staticmethod
    def duplicate_packet_fuzz(original_ms_sequence, mutate_index):
        # 复制[random(0, mutate_index), mutate_index]索引范围内的数据包，将其插入mutate_index+1的位置
        duplicate_index = random.randint(0, mutate_index)
        tmp_index = mutate_index
        for ms in original_ms_sequence[duplicate_index: mutate_index + 1]:
            original_ms_sequence.insert(tmp_index + 1, copy.deepcopy(ms))
            tmp_index += 1
        return original_ms_sequence

    @staticmethod
    def pre_insert_packet_fuzz(original_ms_sequence, mutate_index):
        if random.random() < 0.3:
            if original_ms_sequence[mutate_index].ms_name == 'CONNECT':
                original_ms_sequence.insert(mutate_index, MQTT_Mutate_Space('CONNACK'))
            elif original_ms_sequence[mutate_index].ms_name == 'SUBSCRIBE':
                original_ms_sequence.insert(mutate_index, MQTT_Mutate_Space('SUBACK'))
            elif original_ms_sequence[mutate_index].ms_name == 'UNSUBSCRIBE':
                original_ms_sequence.insert(mutate_index, MQTT_Mutate_Space('UNSUBACK'))
            elif original_ms_sequence[mutate_index].ms_name == 'PUBLISH':
                original_ms_sequence.insert(mutate_index, MQTT_Mutate_Space(
                    random.choice(('PUBACK', 'PUBREC', 'PUBREL', 'PUBCOMP')))
                                            )
            else:
                original_ms_sequence.insert(mutate_index, MQTT_Mutate_Space('DISCONNECT'))
            return original_ms_sequence
        else:
            inserted_ms_name = random.choice(('CONNACK',
                                              'PUBACK', 'PUBREC', 'PUBREL', 'PUBCOMP',
                                              'SUBACK', 'UNSUBACK',
                                              'PINGRESP', 'PINGREQ'))
            original_ms_sequence.insert(mutate_index, MQTT_Mutate_Space(inserted_ms_name))
            return original_ms_sequence

    @staticmethod
    def post_insert_packet_fuzz(original_ms_sequence, mutate_index):
        if random.random() < 0.3:
            if original_ms_sequence[mutate_index].ms_name == 'CONNECT':
                original_ms_sequence.insert(mutate_index + 1, MQTT_Mutate_Space('CONNACK'))
            elif original_ms_sequence[mutate_index].ms_name == 'SUBSCRIBE':
                original_ms_sequence.insert(mutate_index + 1, MQTT_Mutate_Space('SUBACK'))
            elif original_ms_sequence[mutate_index].ms_name == 'UNSUBSCRIBE':
                original_ms_sequence.insert(mutate_index + 1, MQTT_Mutate_Space('UNSUBACK'))
            elif original_ms_sequence[mutate_index].ms_name == 'PUBLISH':
                original_ms_sequence.insert(mutate_index + 1, MQTT_Mutate_Space(
                    random.choice(('PUBACK', 'PUBREC', 'PUBREL', 'PUBCOMP')))
                                            )
            else:
                original_ms_sequence.insert(mutate_index + 1, MQTT_Mutate_Space('DISCONNECT'))
            return original_ms_sequence
        else:
            inserted_ms_name = random.choice(('CONNACK',
                                              'PUBACK', 'PUBREC', 'PUBREL', 'PUBCOMP',
                                              'SUBACK', 'UNSUBACK',
                                              'PINGRESP', 'PINGREQ'))
            original_ms_sequence.insert(mutate_index + 1, MQTT_Mutate_Space(inserted_ms_name))
            return original_ms_sequence


def radamsa_fuzz(original_str):
    p = Popen(['../radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)

    try:
        fuzzed_str = p.communicate(input=original_str.encode())[0].decode(errors='replace')
    except UnicodeDecodeError:
        fuzzed_str = original_str

    return fuzzed_str


class Generate_Init_Input:
    def __init__(self, pkt_type):
        self.pkt_type = pkt_type

    def generate_for_msg(self):
        with open('data/generation_topic_and_msg.json', 'r') as file:
            data = json.load(file)

        # 提取所有的topic和message到列表中
        topics = []
        messages = []

        for item in data['data']:
            topics.append(item['topic'])
            messages.append(item['message'])

        return [topics, messages]

    def generate_for_nums(self):
        pass


if __name__ == '__main__':
    print(radamsa_fuzz('xxxxx'))
