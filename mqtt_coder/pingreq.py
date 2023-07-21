from mqtt_coder.connect import Connect
from mqtt_coder.packet import Packet
from mqtt_coder.packet import packetTest

class Pingreq(Packet):
    def __init__(self, protocol_version = None):
        super().__init__()

        self.payload = "c000"
        
if __name__ == "__main__":
    packetTest([Connect, Pingreq], 300)
