from mqtt_decoder.protocol_parser import ProtocolParser as Parser
import sys
# sys.path.append("generators")

from mqtt_coder.connect import Connect
from mqtt_coder.pingresp import Pingresp

from mqtt_coder.packet import sendToBroker

import random

class PingrespParser(Parser):
    def __init__(self, payload, protocol_version):
        super().__init__(payload, protocol_version)

def test():
    protocol_version = random.randint(3, 5)
    connect = Connect(protocol_version)
    payload = Pingresp(protocol_version)
    sendToBroker("localhost", 1883, connect.toString() + payload.toString())
    parser = PingrespParser(payload.toString(), protocol_version)
    print(parser.G_fields)
    print(parser.H_fields)

if __name__ == "__main__":
    test()