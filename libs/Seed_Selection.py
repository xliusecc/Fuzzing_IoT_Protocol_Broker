import json


class Seeds_Pool:
    def __init__(self, seed_file):
        self.pool = {
            "CONNECT": [],
            "CONNACK": [],
            "AUTH": [],
            "PUBLISH": [],
            "PUBACK": [],
            "PUBREC": [],
            "PUBREL": [],
            "PUBCOMP": [],
            "SUBSCRIBE": [],
            "SUBACK": [],
            "UNSUBSCRIBE": [],
            "UNSUBACK": [],
            "PINGREQ": [],
            "PINGRESP": [],
            "DISCONNECT": []
        }

    def parse_seed_file(self, seed_file):
        # 解析json file
        with open(seed_file, 'r') as f:
            seeds = json.load(f)
