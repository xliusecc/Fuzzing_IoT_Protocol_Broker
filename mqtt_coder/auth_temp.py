from mqtt_coder.connect import Connect
from mqtt_coder.packet import Packet
from mqtt_coder.packet import packetTest
from mqtt_coder.properties import Properties

class AuthVariableHeader(Packet):
    def __init__(self, fuzz_mode, packet_parameters):
        super().__init__()
        if fuzz_mode == "state_fuzz":
            self.reason_code = self.fromValuetoBinaryData(None, 1, True, packet_parameters["Reason_Code"])
        else:
            self.reason_code = self.toBinaryData(None, 1, True)

        # self.reason_code = self.toBinaryData(None, 1, True)
        self.payload.append(self.reason_code)

        if fuzz_mode == "state_fuzz":
            self.properties = Properties([0x15, 0x16, 0x1f, 0x26], packet_parameters)
        else:
            self.properties = Properties([0x15, 0x16, 0x1f, 0x26])

        self.payload.append(self.properties.toString())

class Auth(Packet):
    def __init__(self, fuzz_mode, packet_parameters, protocol_version = None):
        super().__init__()

        self.fixed_header = "f0"
        self.variable_header = AuthVariableHeader(fuzz_mode, packet_parameters)

        remaining_length = self.variable_header.getByteLength()

        self.payload = [self.fixed_header, self.toVariableByte("%x" % remaining_length), self.variable_header.toString()]


        
if __name__ == "__main__":
    packetTest([Connect, Auth], 300)