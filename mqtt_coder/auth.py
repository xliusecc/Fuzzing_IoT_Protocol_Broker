from mqtt_coder.connect import Connect
from mqtt_coder.packet import Packet
from mqtt_coder.packet import packetTest
from mqtt_coder.properties import Properties, constraint_declared_property_length


class AuthVariableHeader(Packet):
    def __init__(self, fuzz_mode="gen_fuzz", packet_parameters=None):
        super().__init__()

        packet_parameters = packet_parameters or {}
        if fuzz_mode == "state_fuzz":
            reason_value = packet_parameters.get("Reason_Code")
            self.reason_code = None if reason_value is None else \
                self.fromValuetoBinaryData(None, 1, True, reason_value)
        else:
            self.reason_code = self.toBinaryData(None, 1, True)
        if self.reason_code is not None:
            self.payload.append(self.reason_code)

        if fuzz_mode == "state_fuzz":
            self.properties = Properties(
                None, packet_parameters.get("Property", {}), fuzz_mode,
                constraint_declared_property_length(packet_parameters))
        else:
            self.properties = Properties([0x15, 0x16, 0x1f, 0x26])
        self.payload.append(self.properties.toString())


class Auth(Packet):
    def __init__(self, fuzz_mode="gen_fuzz", packet_parameters=None, protocol_version=None):
        super().__init__()

        self.fixed_header = "f0"
        self.variable_header = AuthVariableHeader(fuzz_mode, packet_parameters)

        remaining_length = self.variable_header.getByteLength()

        self.payload = [self.fixed_header, self.toVariableByte("%x" % remaining_length),
                        self.variable_header.toString()]


if __name__ == "__main__":
    packetTest([Connect, Auth], 300)
