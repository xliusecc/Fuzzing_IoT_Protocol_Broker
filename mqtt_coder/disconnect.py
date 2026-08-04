from mqtt_coder.packet import Packet
from mqtt_coder.packet import packetTest
from mqtt_coder.connect import Connect
from mqtt_coder.properties import Properties, constraint_declared_property_length
import random

class DisconnectVariableHeader(Packet):
    def __init__(self, fuzz_mode, packet_parameters, protocol_version):
        super().__init__()
        if fuzz_mode == "state_fuzz":
            reason_value = packet_parameters.get("Reason_Code")
            self.reason_code = None if reason_value is None else \
                self.fromValuetoBinaryData(None, 1, True, reason_value)
        else:
            self.reason_code = self.toBinaryData(None, 1, True)
        if protocol_version == 5 and self.reason_code is not None:
            self.payload.append(self.reason_code)

        if fuzz_mode == "state_fuzz":
            self.properties = Properties(
                None, packet_parameters["Property"], fuzz_mode,
                constraint_declared_property_length(packet_parameters))
        else:
            self.properties = Properties([0x11, 0x1f, 0x26, 0x1c], None, fuzz_mode)

        if protocol_version == 5:
            self.payload.append(self.properties.toString())
    

class Disconnect(Packet):
    def __init__(self, fuzz_mode, packet_parameters, protocol_version = None):
        super().__init__()

        if protocol_version is None:
            protocol_version = random.randint(3, 5)

        self.fixed_header = ['e0']
        self.variable_header = DisconnectVariableHeader(fuzz_mode, packet_parameters, protocol_version)

        remaining_length = self.variable_header.getByteLength()

        self.payload = [self.fixed_header, self.toVariableByte("%x" % remaining_length), self.variable_header.toString()]

if __name__ == "__main__":
    packetTest([Connect, Disconnect], 250)
