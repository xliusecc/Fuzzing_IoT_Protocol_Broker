from libs.config import config
import copy
# from scapy.sendrecv import sniff
from scapy.all import sniff
from scapy.all import load_contrib

import json
import yaml
import binascii
from libs.utils import *
import pydot
from pprint import pprint


class TemplateGenerator:

    def read_capture(self):
        load_contrib('mqtt')
        plist = sniff(filter=config['Fuzzer']['Filter'], prn=self.log_packet, offline=config['Fuzzer']['MQTT_Sample'])
        return plist

    def create_templates(self, packets):
        templates = {}
        state_templates = []
        while len(packets):
            packet = packets.pop(0)
            # print(packet.summary())
            # print(packet.original)
            # Strip Ether, IP, TCP
            payload = packet.getlayer(3)
            to_broker = packet['TCP'].dport == int(config['Broker']['Port'])
            add_packet_to_templates(templates, to_broker, payload)
            if to_broker:
                add_packet_to_state_templates(state_templates, payload, packet.original)

        # pprint(templates, state_templates)
        return templates, state_templates

    def save_to_disk(self, templates, state_templates):
        templates_new = []
        for key, value in templates.items():
            template = {
                'to_broker': key[0],
                'name': key[1],
                'attributes': value
            }
            templates_new.append(template)

        with open(config['Output']['Templates'], 'w') as outfile:
            json.dump(templates_new, outfile, indent=4, cls=OwnEncoder)

    @staticmethod
    def log_packet(packet):
        # logger.info(packet.summary())
        return packet


class State_Info_Reader:
    def read_mpinspector_yaml(self):
        with open(config['Fuzzer']['MPInspector_yaml'], encoding='utf-8') as mp_yaml:
            data = yaml.load(mp_yaml, Loader=yaml.FullLoader)  # 读取yaml文件
            # print(data)
            return data

    def read_state_machine(self):
        graphs = pydot.graph_from_dot_file(config['Fuzzer']['State_Machine'])
        return graphs

    @staticmethod
    def read_state_trans_rate():
        return float(config['Fuzzer']['State_Trans_Rate'])

    def save_to_disk(self, state_templates):
        with open(config['Output']['State_Templates'], 'w') as outfile:
            json.dump(state_templates, outfile, indent=4, cls=OwnEncoder)


class OwnEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, set):
            return list(obj)
        if isinstance(obj, bytes):
            return binascii.hexlify(obj).decode('utf-8')
        return json.JSONEncoder.default(self, obj)


class TemplateReader:

    def readTeamplates(self):
        with open(config['Fuzzer']['Templates'], 'r') as infile:
            templates = json.load(infile)

        with open(config['Fuzzer']['State_Templates'], 'r') as st:
            state_templates = json.load(st)

        templates_new = {}
        for template in templates:
            templates_new[(template['to_broker'], template['name'])] = template['attributes']
            for name, field in template['attributes']['fields'].items():
                field['values'] = set(field['values'])

        return templates_new, state_templates
