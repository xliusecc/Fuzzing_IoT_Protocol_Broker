from libs.utils import *
from mqtt_coder import auth, connect, connack, publish, puback, pubrec, pubrel, pubcomp, subscribe, suback, unsubscribe, unsuback, pingreq, pingresp, disconnect
from pprint import pprint


config = {
    "mqtt_template_file": "./data/mqtt_v5_template.json",
    "mqtt_seed_file": "./data/seeds.json",
    "sut-info": {
        "host": "127.0.0.1",
        "port": "1883"
    }
}

def debug_4connect_seed():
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
            # selected_test_case["ClientId"] = "dcfvghbjnkml"
            pass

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

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(0.1)

        try:
            s.connect((config["sut-info"]["host"], int(config["sut-info"]["port"])))
        except ConnectionRefusedError:
            print('socket connect fail...retrying')

        s.send(pkt_bytearray)
        ready = select.select([s], [], [], 0.2)
        if ready[0]:
            try:
                recv = s.recv(1024)
                print('\033[32mresponse: %s\033[0m' % binascii.hexlify(recv))
            except socket.timeout:
                print('\033[31mtime out!\033[0m')  # 会发生吗？
            except ConnectionResetError:
                print('\033[31mConnection closed after sending the payload\033[0m')
        else:
            print('\033[31mError:\t\t\tBroker was not ready for reading.Shutdown this sock\033[0m')
            # save_as_pcap(state_var.log_for_pkt, './data/log_pkt/timeout/')
            s.close()

        # return pkt_bytearray


def debug_4publish_seed():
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
    packet_name = "UNSUBSCRIBE"
    # qos = 0
    tmp_seed_list = []
    # if packet_name not in ["CONNECT", "DISCONNECT", "PUBREL"]:
    #     for seed_template in pool[packet_name]:
    #         # 找到列表中qos相符的种子
    #         if seed_template["Qos"] == qos:
    #             tmp_seed_list.append(seed_template)
    # else:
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
        time.sleep(0.2)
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
        # if "Qos" in selected_seed:
        #     selected_test_case["Qos"] = qos
        if "ClientId" in selected_seed:
            # selected_test_case["ClientId"] = "dcfvghbjnkml"
            pass

        para_list = ["ClientId"]  # 白名单，与种子列表有关，请谨慎添加种子列表中没有的字段
        for key in list(selected_test_case.keys()):
            if key in para_list:
                continue
            v = selected_test_case[key]
            if isinstance(v, (str, dict)) and len(v) == 0:
                del selected_test_case[key]

        pprint(selected_test_case)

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

        print(pkt)
        pkt_bytearray = binascii.unhexlify(pkt)
        print(pkt_bytearray)

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(0.1)

        try:
            s.connect((config["sut-info"]["host"], int(config["sut-info"]["port"])))
        except ConnectionRefusedError:
            print('socket connect fail...retrying')

        s.send(b'\x10@\x00\x04MQTT\x05\xc2\x88\xc0\x12\x1199\x17\x00\x19\x00!99"99\'7772\x00\x0cmy_client_id\x00\x05test1\x00\x0ctestpassword')
        print(binascii.hexlify(s.recv(1024)))

        s.send(pkt_bytearray)
        ready = select.select([s], [], [], 0.2)
        if ready[0]:
            try:
                recv = s.recv(1024)
                print('\033[32mresponse: %s\033[0m' % binascii.hexlify(recv))
            except socket.timeout:
                print('\033[31mtime out!\033[0m')  # 会发生吗？
            except ConnectionResetError:
                print('\033[31mConnection closed after sending the payload\033[0m')
        else:
            print('\033[31mError:\t\t\tBroker was not ready for reading.Shutdown this sock\033[0m')
            s.send(b'22\x00\x11/devices/me/state\xa1\xb6\x00{"msg": "this is a payload"}')
            # print(binascii.hexlify(s.recv(1024)))
            s.recv(1024)
            # save_as_pcap(state_var.log_for_pkt, './data/log_pkt/timeout/')
            s.close()
        s.close()


def debug_singal_seed():
    packet_name = "CONNECT"
    tmp = {'CleanStart': 1,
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

    seed = {'CleanStart': 1,
             'ClientId': 'dcfvghbjnkml',
             'Password': 'testpassword',
             'PasswordFlag': 1,
             'Receive_Maximum': "30",
             'Maximum_Packet_Size': "2048",
             'Request_Problem_Information': 0,
             'Request_Response_Information': 1,
             'Reserved': 0,

             'Topic_Alias_Maximum': "10",
             'User_Property': {'key1': 'dfgh/gr*ds', 'key2': 'value2'},
             'Username': 'test1',
             'UsernameFlag': 1,
             'WillFlag': 0,
             'WillPayload': 'EGAFGREG',
             'WillTopic': 'GFDTDG',
             'Willqos': 0,
             'WillretainFlag': 0}

    seed = {'Topic': '/devices/me/state', 'Qos': 0, 'TopicNums': 1, 'Packet_Identifier': ['72', 'da']}

    seed = {'Msg': 'gdr3245**&^%$', 'Topic': 'my_topic', 'Qos': 1, 'Retain': 0, 'Dup': 0, 'Packet_Identifier': ['5e', '44'], 'Subscription_Identifier': 1234, 'Index': 0}

    seed = {'Dup': 0,
             'Index': 0,
             'Msg': 'kiufyjhgtfdsrggf',
             'Packet_Identifier': ['d0', 'e7'],
             'Qos': 0,
             'Retain': 0,
             'Topic': 'my_topic'}

    # seed = {'Index': 0,
    #          'NoLocal': 0,
    #          'Packet_Identifier': ['1d', 'c0'],
    #          'Qos': 1,
    #          'RetainAsPublished': 0,
    #          'RetainHandling': 0,
    #          'Subscription_Identifier': 1,
    #          'Topic': 'my_topic',
    #          'TopicNums': 2147483}

    seed = {'Assigned_Client_Identifier': 'ce$C*ZBnFwSRA',
             'CleanStart': 1,
             'ClientId': 'oZbAEnYSkDfy',
             'Maximum_Packet_Size': '7772',
             'Password': 'testpassword',
             'PasswordFlag': 1,
             'Payload_Format_Indicator': ['ee'],
             'Reason_String': 'V[htk^<buL7Y|44oj',
             'Receive_Maximum': ['89', '65'],
             'Request_Problem_Information': ['eb'],
             'Request_Response_Information': ['a3'],
             'Reserved': 0,
             'Server_Keep_Alive': ['47', 'e5'],
             'Server_Reference': 'E]8',
             'Session_Expiry_Interval': '99',
             'Topic_Alias_Maximum': ['47', '64'],
             'User_Property': {'\rq*4': 'x$\x0bd\x0b["QgCN*V ZJ8',
                               '/%I=\r`FJp~0v4$TVVC ?!\\:F>uYKD+=2H}%)uLIJ9!CB9/eWhFSGkO#i7l/W{S"=cI+\x0bT=K~))3y+RMrAN$,oh:}k': 'V`EV77\\WE}ce\n'
                                                                                                                                 'sw"<\\WhcfUkn1M6XF},3\x0b'
                                                                                                                                 'zdL\n'
                                                                                                                                 'pMZ\x0c'
                                                                                                                                 'erq4\x0c'
                                                                                                                                 '.",(rM',
                               'C6S5ihu': 'JQWfUir_L~-Y#["mV>bti6=(o}wG~hZTT<\n'
                                          '2?S{/43VP~\\.5!\x0c'
                                          '|Kx]',
                               "Hk[$m\t^/e~W5m@-u:i\x0b\x0c*#XJKg\raK'UDay`fu/D|wy^/=Ryz5VplYM{GJUY.t-l[i\tjMl": '\\F',
                               '_%\x0b0CNE=d\';G8K.m(5z7~,pu}nT=hFK(#S-=\tZ)3P5vk@%^|;Gb}ws\\be@edCCK+u/="$K%E9A"y1I;H-w5\x0b\'3Mi4qJ': '.g=:_R*`Eg-8m@c0M}jz|^q]NUtA\r'
                                                                                                                                        'ed/R={-Dgp;5lO$;/_0x$w'},
             'Username': 'test1',
             'UsernameFlag': 1,
             'WillFlag': 0,
             'WillPayload': '',
             'WillTopic': '',
             'Willqos': 0,
             'WillretainFlag': 0}

    # if "Packet_Identifier" in seed:
    #     seed["Packet_Identifier"] = []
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
    return pkt_bytearray


def gen_pkt(packet_name):
    if packet_name == "CONNECT":
        pkt = connect.Connect("gen_fuzz", {}, protocol_version= 5).toString()
        # pkt = connect.Connect("state_fuzz", parameter_dict, protocol_version=3).toString()
    elif packet_name == "PUBLISH":
        pkt = publish.Publish("gen_fuzz", {}, protocol_version= 5).toString()
        # pkt = publish.Publish("state_fuzz", parameter_dict, protocol_version=3).toString()
    elif packet_name == "PUBREL":
        pkt = pubrel.Pubrel("gen_fuzz", {}, protocol_version= 5).toString()
        # pkt = pubrel.Pubrel("state_fuzz", parameter_dict, protocol_version=3).toString()
    elif packet_name == "SUBSCRIBE":
        pkt = subscribe.Subscribe("gen_fuzz", {}, protocol_version= 5).toString()
        # pkt = subscribe.Subscribe("state_fuzz", parameter_dict, protocol_version=3).toString()
    elif packet_name == "UNSUBSCRIBE":
        pkt = unsubscribe.Unsubscribe("gen_fuzz", {}, protocol_version= 5).toString()
    elif packet_name == "PINGREQ":
        pkt = pingreq.Pingreq().toString()
    elif packet_name == "DISCONNECT":
        pkt = disconnect.Disconnect("gen_fuzz", {}, protocol_version= 5).toString()
    elif packet_name == "PUBACK":
        pkt = puback.Puback().toString()
    elif packet_name == "PUBREC":
        pkt = pubrec.Pubrec().toString()
    elif packet_name == "PUBCOMP":
        pkt = pubcomp.Pubcomp().toString()
    elif packet_name == "SUBACK":
        pkt = suback.Suback().toString()
    elif packet_name == "UNSUBACK":
        pkt = unsuback.Unsuback().toString()
    elif packet_name == "PINGRESP":
        pkt = pingresp.Pingresp().toString()
    elif packet_name == "AUTH":
        pkt = auth.Auth().toString()
    elif packet_name == "CONNACK":
        pkt = connack.Connack().toString()
    else:
        raise ValueError("Invalid Packet Name")

    return pkt


def test_for_seed_generation():
    for pkt_name in ["CONNECT", "PUBLISH", "PUBREL", "SUBSCRIBE", "UNSUBSCRIBE", "PINGREQ",
                "DISCONNECT", "PUBACK", "PUBREC", "PUBCOMP", "SUBACK", "UNSUBACK", "PINGRESP"]:
        print(pkt_name)

        pkt = gen_pkt(pkt_name)
        pkt += gen_pkt("DISCONNECT")

        pkt_bytearray = binascii.unhexlify(pkt)

        print(pkt)
        print(pkt_bytearray)



if __name__ == "__main__":
    # start_mqtt_broker("mosquitto -c /etc/mosquitto/conf.d/mos.conf -p 1883 -v")
    # # =========sigal=============
    # pkt_bytearrray = debug_singal_seed()
    # s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # # s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # s.settimeout(0.1)
    #
    # try:
    #     s.connect((config["sut-info"]["host"], int(config["sut-info"]["port"])))
    # except ConnectionRefusedError:
    #     print('socket connect fail...retrying')
    #
    # s.send(pkt_bytearrray)
    # ready = select.select([s], [], [], 0.2)
    # if ready[0]:
    #     try:
    #         recv = s.recv(1024)
    #         print('\033[32mresponse: %s\033[0m' % binascii.hexlify(recv))
    #     except socket.timeout:
    #         print('\033[31mtime out!\033[0m')  # 会发生吗？
    #     except ConnectionResetError:
    #         print('\033[31mConnection closed after sending the payload\033[0m')
    # else:
    #     print('\033[31mError:\t\t\tBroker was not ready for reading.Shutdown this sock\033[0m')
    #     # save_as_pcap(state_var.log_for_pkt, './data/log_pkt/timeout/')
    #     s.close()

    # debug_4publish_seed()
    # test_for_seed_generation()
    # 计算debug_single_seed函数的执行时间
    start = time.time()
    debug_singal_seed()
    end = time.time()
    print("Execution Time: ", end - start)
    # debug_singal_seed()
