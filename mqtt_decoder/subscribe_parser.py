from mqtt_decoder.protocol_parser import ProtocolParser as Parser
import sys
# sys.path.append("generators")

from mqtt_coder.connect import Connect
from mqtt_coder.subscribe import Subscribe

from mqtt_coder.packet import sendToBroker

import random

class SubscribeParser(Parser):
    def __init__(self, payload, protocol_version):
        super().__init__(payload, protocol_version)

        self.index = self.insertTwoBytesNoIdentifier("Packet_Identifier", payload, self.index, False)

        if protocol_version == 5:
            self.parseProperties()

        while self.index < len(payload):
            self.index = self.insertStringListNoIdentifier("Topic", payload, self.index, False)
            self.index = self.insertByteListNoIdentifier("subscription options", payload, self.index, True)

def test():
    protocol_version = random.randint(3, 5)
    connect = Connect(protocol_version)
    payload = Subscribe(protocol_version)
    sendToBroker("localhost", 1883, connect.toString() + payload.toString())
    parser = SubscribeParser(payload.toString(), protocol_version)
    print(parser.G_fields)
    print(parser.H_fields)

if __name__ == "__main__":
    test()