import json

try:
    from libs.config import ConfigManager
except ModuleNotFoundError:  # pragma: no cover - fallback for direct script execution
    from config import ConfigManager

# 获取单例实例
config_manager = ConfigManager()
# 获取配置
config = config_manager.get_config()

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
            "UNSUBSCRIBE": [],
            # "UNSUBACK": [],
            # "PINGREQ": [],
            # "PINGRESP": [],
            "DISCONNECT": []
        }

        self.saved_pool = []

        # 解析json file
        with open(seed_file, 'r') as f:
            seeds = json.load(f)

        for pkt_type in self.pool.keys():
            if pkt_type in seeds:
                self.pool[pkt_type] = seeds[pkt_type]

    def add_testcase_to_pool(self, pkt_type, constraint, sequence_pair_list):
        self.pool[pkt_type].append(constraint)
        self.saved_pool.append(sequence_pair_list)
