from mqtt_decoder.protocol_parser import ProtocolParser as Parser
import sys
# sys.path.append("generators")

from mqtt_coder.connect import Connect
from mqtt_coder.unsubscribe import Unsubscribe

from mqtt_coder.packet import sendToBroker

import random

class UnsubscribeParser(Parser):
    def __init__(self, payload, protocol_version):
        super().__init__(payload, protocol_version)

        self.index = self.insertTwoBytesNoIdentifier("Packet_Identifier", payload, self.index, False)

        if protocol_version == 5:
            self.parseProperties()

        while self.index < len(payload):
            self.index = self.insertStringListNoIdentifier("Topic", payload, self.index, False)

def test():
    protocol_version = random.randint(3, 5)
    connect = Connect(protocol_version)
    payload = Unsubscribe(protocol_version)
    sendToBroker("localhost", 1883, connect.toString() + payload.toString())
    parser = UnsubscribeParser(payload.toString(), protocol_version)
    print(parser.G_fields)
    print(parser.H_fields)

if __name__ == "__main__":
    test()