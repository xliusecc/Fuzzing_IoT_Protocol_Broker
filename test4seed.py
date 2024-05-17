from libs.utils import *
from mqtt_coder import connect, connack, publish, puback, pubrec, pubrel, pubcomp, subscribe, suback, unsubscribe, unsuback, pingreq, pingresp, disconnect
from pprint import pprint


config = {
    "mqtt_template_file": "./data/mqtt_v5_template.json",
    "mqtt_seed_file": "./data/seeds.json"
}

def debug_seed(self, packet_name, constraint=None):
    pool = {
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

    # 解析json file
    with open("./data/seeds.json", 'r') as f:
        seeds = json.load(f)

    for pkt_type in pool.keys():
        if pkt_type in seeds:
            pool[pkt_type] = seeds[pkt_type]
    # qos = self.Phase_State_Var["Qos"]
    constraint = None
    packet_name = "CONNECT"
    qos = 0
    tmp_seed_list = []
    if packet_name not in ["CONNECT", "DISCONNECT", "PUBREL"]:
        for seed_template in pool[packet_name]:
            # 找到列表中qos相符的种子
            if seed_template["Qos"] == qos:
                tmp_seed_list.append(seed_template)
    else:
        tmp_seed_list = pool[packet_name]

    if len(tmp_seed_list) == 0:
        exit(
            f"select_seed in tmp_seed_list Error: \n Qos: {qos} \n packet_name: {packet_name} \n constraint: {constraint} \n")

    if constraint is None:
        selected_seed = random.choice(tmp_seed_list)
    else:
        # 根据约束条件选择种子
        selected_seed = get_seed_from_constraint(tmp_seed_list, constraint)

    for seed in tmp_seed_list:
        with open(config["mqtt_template_file"], "r") as f:
            template = json.load(f)[packet_name]

        # debug info
        if seed is None:
            exit(
                f"select_seed in select_seed error: \n Qos: {qos} \n packet_name: {packet_name} \n constraint: {constraint} \n")
        if template is None:
            exit(
                f"select_seed in template error: \n Qos: {qos} \n packet_name: {packet_name} \n constraint: {constraint} \n")

        template.update(seed)
        selected_test_case = template

        if "Packet_Identifier" in selected_seed:
            selected_test_case["Packet_Identifier"] = ["a1", "b6"]
        if "Qos" in selected_seed:
            selected_test_case["Qos"] = qos
        if "ClientId" in selected_seed:
            selected_test_case["ClientId"] = "dcfvghbjnkml"

        para_list = ["ClientId"]  # 白名单，与种子列表有关，请谨慎添加种子列表中没有的字段
        for key in list(selected_test_case.keys()):
            if key in para_list:
                continue
            v = selected_test_case[key]
            if isinstance(v, (str, dict)) and len(v) == 0:
                del selected_test_case[key]

        # 生成数据包
        if packet_name == "CONNECT":
            pkt = connect.Connect("state_fuzz", selected_test_case, protocol_version=5).toString()
            # pkt = connect.Connect("state_fuzz", parameter_dict, protocol_version=3).toString()
        elif packet_name == "PUBLISH":
            pkt = publish.Publish("state_fuzz", selected_test_case, protocol_version=5).toString()
            # pkt = publish.Publish("state_fuzz", parameter_dict, protocol_version=3).toString()
        elif packet_name == "PUBREL":
            pkt = pubrel.Pubrel("state_fuzz", selected_test_case, protocol_version=5).toString()
            # pkt = pubrel.Pubrel("state_fuzz", parameter_dict, protocol_version=3).toString()
        elif packet_name == "SUBSCRIBE":
            pkt = subscribe.Subscribe("state_fuzz", selected_test_case, protocol_version=5).toString()
            # pkt = subscribe.Subscribe("state_fuzz", parameter_dict, protocol_version=3).toString()
        elif packet_name == "UNSUBSCRIBE":
            pkt = unsubscribe.Unsubscribe("state_fuzz", selected_test_case, protocol_version=5).toString()
        elif packet_name == "PINGREQ":
            pkt = pingreq.Pingreq().toString()
        elif packet_name == "DISCONNECT":
            pkt = disconnect.Disconnect("state_fuzz", selected_test_case, protocol_version=5).toString()
        else:
            raise ValueError("Invalid Packet Name")

        pprint(selected_test_case)
        print(pkt)
        pkt_bytearray = binascii.unhexlify(pkt)
        print(pkt_bytearray)


def debug_singal_seed():
    packet_name = "CONNECT"
    seed = {'CleanStart': 1,
             'ClientId': 'dcfvghbjnkml',
             'Maximum_Packet_Size': 2048,
             'Password': 'testpassword',
             'PasswordFlag': 1,
             'Receive_Maximum': 1000,
             'Request_Problem_Information': 1,
             'Request_Response_Information': 1,
             'Reserved': 0,
             'Session_Expiry_Interval': 600,
             'Topic_Alias_Maximum': 20,
             'User_Property': {'key1': 'value1', 'key2': 'value2'},
             'Username': 'test1',
             'UsernameFlag': 1,
             'WillFlag': 0,
             'WillPayload': 'EGAFGREG',
             'WillTopic': 'GFDTDG',
             'Willqos': 0,
             'WillretainFlag': 0}

    if "Packet_Identifier" in seed:
        seed["Packet_Identifier"] = []
    if "Qos" in seed:
        seed["Qos"] = 0
    if "ClientId" in seed:
        seed["ClientId"] = "dfghjhdfghjk"

    para_list = ["ClientId"]  # 白名单，与种子列表有关，请谨慎添加种子列表中没有的字段
    for key in list(seed.keys()):
        if key in para_list:
            continue
        v = seed[key]
        if isinstance(v, (str, dict)) and len(v) == 0:
            del seed[key]

    # 生成数据包
    if packet_name == "CONNECT":
        pkt = connect.Connect("state_fuzz", seed, protocol_version=5).toString()
        # pkt = connect.Connect("state_fuzz", parameter_dict, protocol_version=3).toString()
    elif packet_name == "PUBLISH":
        pkt = publish.Publish("state_fuzz", seed, protocol_version=5).toString()
        # pkt = publish.Publish("state_fuzz", parameter_dict, protocol_version=3).toString()
    elif packet_name == "PUBREL":
        pkt = pubrel.Pubrel("state_fuzz", seed, protocol_version=5).toString()
        # pkt = pubrel.Pubrel("state_fuzz", parameter_dict, protocol_version=3).toString()
    elif packet_name == "SUBSCRIBE":
        pkt = subscribe.Subscribe("state_fuzz", seed, protocol_version=5).toString()
        # pkt = subscribe.Subscribe("state_fuzz", parameter_dict, protocol_version=3).toString()
    elif packet_name == "UNSUBSCRIBE":
        pkt = unsubscribe.Unsubscribe("state_fuzz", seed, protocol_version=5).toString()
    elif packet_name == "PINGREQ":
        pkt = pingreq.Pingreq().toString()
    elif packet_name == "DISCONNECT":
        pkt = disconnect.Disconnect("state_fuzz", seed, protocol_version=5).toString()
    else:
        raise ValueError("Invalid Packet Name")

    pprint(seed)
    print(pkt)
    pkt_bytearray = binascii.unhexlify(pkt)
    print(pkt_bytearray)


if __name__ == "__main__":
    debug_singal_seed()
