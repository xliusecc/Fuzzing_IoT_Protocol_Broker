import json


def load_config(config_path='./config.json'):
    with open(config_path) as f:
        config = json.load(f)
    return config


config = load_config()

class Seeds_Pool:
    def __init__(self, seed_file=config["init_seeds_file"]):
        self.pool = {
            "CONNECT": [],
            # "CONNACK": [],
            "AUTH": [],
            "PUBLISH": [],
            # "PUBACK": [],
            # "PUBREC": [],
            "PUBREL": [],
            # "PUBCOMP": [],
            "SUBSCRIBE": [],
            # "SUBACK": [],
            "UNSUBSCRIBE": []
            # "UNSUBACK": [],
            # "PINGREQ": [],
            # "PINGRESP": [],
            # "DISCONNECT": []
        }

        # 解析json file
        with open(seed_file, 'r') as f:
            seeds = json.load(f)

        for pkt_type in self.pool.keys():
            if pkt_type in seeds:
                self.pool[pkt_type] = seeds[pkt_type]

