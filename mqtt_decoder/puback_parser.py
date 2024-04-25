from mqtt_decoder.protocol_parser import ProtocolParser as Parser
import sys
# sys.path.append("generators")

from mqtt_coder.connect import Connect
from mqtt_coder.puback import Puback

from mqtt_coder.packet import sendToBroker

import random

class PubackParser(Parser):
    def __init__(self, payload, protocol_version):
        super().__init__(payload, protocol_version)

        self.index = self.insertTwoBytesNoIdentifier("Packet_Identifier", payload, self.index, False)

        if protocol_version == 5:
            self.index = self.insertByteNoIdentifier("Reason_Code", payload, self.index, True)

            self.parseProperties()

def test():
    # protocol_version = random.randint(3, 5)
    # connect = Connect(protocol_version)
    # payload = Puback(protocol_version)
    # sendToBroker("localhost", 1883, connect.toString() + payload.toString())
    # parser = PubackParser(payload.toString(), protocol_version)
    # print(parser.G_fields)
    # print(parser.H_fields)
    protocol_version = 5
    with open("../libs/puback_pkt.txt", "r") as file:
        # 初始化一个空列表，用于存储提取出的 payload
        payloads = []

        # 逐行读取文件内容
        for line in file:
            # 检查当前行是否包含 "Sending payload:"，如果是则提取 payload 并添加到列表中
            if "Sending payload:" in line:
                # 使用字符串切片提取 payload，并去除首尾的空白字符
                payload = line.split("Sending payload:")[1].strip()
                # payload = payload.encode(encoding='utf-8')
                # 将提取出的 payload 添加到列表中
                payloads.append(payload)
                print(f"===={payload}====")
                parser = PubackParser(payload, protocol_version)
                print(parser.G_fields)
                print(parser.H_fields)

if __name__ == "__main__":
    test()