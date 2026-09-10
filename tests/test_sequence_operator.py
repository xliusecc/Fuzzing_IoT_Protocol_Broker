import unittest

from libs.Mutation_Operator import Sequence_Operator


class SequenceOperatorTests(unittest.TestCase):
    @staticmethod
    def constraint():
        return {
            "PacketInfo": {
                "PacketName": "CONNECT",
                "ParameterName": "Maximum_Packet_Size",
                "Property": "Status",
                "Constraint": "SET",
            }
        }

    def test_compliant_set_uses_safe_packet_size_default(self):
        operator = Sequence_Operator({})
        packet = {}

        operator.replace_compliance_data_to_templeate(self.constraint(), packet)

        self.assertEqual(packet["Maximum_Packet_Size"], 65535)

    def test_compliant_set_preserves_existing_packet_size(self):
        operator = Sequence_Operator({})
        packet = {"Maximum_Packet_Size": 1024}

        operator.replace_compliance_data_to_templeate(self.constraint(), packet)

        self.assertEqual(packet["Maximum_Packet_Size"], 1024)

    def test_constraint_violation_still_removes_packet_size(self):
        operator = Sequence_Operator({})
        packet = {"Maximum_Packet_Size": 1024}

        operator.mutate_data_to_template(self.constraint(), packet)

        self.assertIsNone(packet["Maximum_Packet_Size"])


if __name__ == "__main__":
    unittest.main()
