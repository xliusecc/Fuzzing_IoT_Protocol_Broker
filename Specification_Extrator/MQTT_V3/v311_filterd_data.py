satisfied_tp = [
{'RAW': 'Topic Names and Topic Filters are UTF-8 encoded strings, they MUST '
        'NOT encode to more than 65535 bytes.',
 'SSP': {'PUBLISH': {'M': [{'Pre-Condition': [],
                            'Specification': [{'Constrain': ['<=', 65535],
                                               'ParameterName': 'Topic',
                                               'Property': 'Length'}]}]},
         'SUBSCRIBE': {'M': [{'Pre-Condition': [],
                              'Specification': [{'Constrain': ['<=', 65535],
                                                 'ParameterName': 'Topic',
                                                 'Property': 'Length'}]}]}},
 'confident': 100},
{'Confident': 100,
 'RAW': 'The Server MUST validate that the reserved flag in the CONNECT '
        'Control Packet is set to zero and disconnect the Client if it is not '
        'zero.',
 'SSP': {'CONNECT': {'M': [{'Pre-Condition': [],
                            'Specification': [{'Constrain': ['=', 0],
                                               'ParameterName': 'Reserved',
                                               'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'If the Will Flag is set to 0, then the Will QoS MUST be set to 0 '
        '(0x00).',
 'SSP': {'CONNECT': {'M': [{'Pre-Condition': [{'Constrain': ['=', 0],
                                               'ParameterName': 'WillFlag',
                                               'Property': 'Value'}],
                            'Specification': [{'Constrain': ['=', 0],
                                               'ParameterName': 'Willqos',
                                               'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'If the Will Flag is set to 1, the value of Will QoS can be 0 (0x00), '
        '1 (0x01), or 2 (0x02). It MUST NOT be 3 (0x03).',
 'SSP': {'CONNECT': {'M': [{'Pre-Condition': [{'Constrain': ['=', 1],
                                               'ParameterName': 'WillFlag',
                                               'Property': 'Value'}],
                            'Specification': [{'Constrain': ['=', [0, 1, 2]],
                                               'ParameterName': 'Willqos',
                                               'Property': 'Value'}]}],
                     'MN': [{'Pre-Condition': [{'Constrain': ['=', 1],
                                                'ParameterName': 'WillFlag',
                                                'Property': 'Value'}],
                             'Specification': [{'Constrain': ['=', 3],
                                                'ParameterName': 'Willqos',
                                                'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'If the User Name Flag is set to 0, the Password Flag MUST be set to '
        '0.',
 'SSP': {'CONNECT': {'M': [{'Pre-Condition': [{'Constrain': ['=', 0],
                                               'ParameterName': 'UsernameFlag',
                                               'Property': 'Value'}],
                            'Specification': [{'Constrain': ['=', 0],
                                               'ParameterName': 'PasswordFlag',
                                               'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'If the Client supplies a zero-byte ClientId, the Client MUST also set '
        'CleanSession to 1.',
 'SSP': {'CONNECT': {'M': [{'Pre-Condition': [{'Constrain': ['=', 0],
                                               'ParameterName': 'ClientId',
                                               'Property': 'Length'}],
                            'Specification': [{'Constrain': ['=', 1],
                                               'ParameterName': 'CleanStart',
                                               'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'The DUP flag MUST be set to 0 for all QoS 0 messages.',
 'SSP': {'PUBLISH': {'M': [{'Pre-Condition': [{'Constrain': ['=', 0],
                                               'ParameterName': 'Qos',
                                               'Property': 'Value'}],
                            'Specification': [{'Constrain': ['=', 0],
                                               'ParameterName': 'Dup',
                                               'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'The Server MUST treat a SUBSCRIBE packet as malformed and close the '
        'Network Connection if any of Reserved bits in the payload are '
        'non-zero, or QoS is not 0,1 or 2.',
 'SSP': {'SUBSCRIBE': {'M': [{'Pre-Condition': [{'Constrain': ['!=',
                                                               [0, 0, 0, 0]],
                                                 'ParameterName': 'Reserved',
                                                 'Property': 'Value'},
                                                {'Constrain': ['!=', [0, 1, 2]],
                                                 'ParameterName': 'Qos',
                                                 'Property': 'Value'}],
                              'Specification': [{'Action': 'CCASP',
                                                 'Object': 'Server'}]}]}}},
{'Confident': 100,
 'RAW': 'The Server MUST validate that reserved bits are set to zero and '
        'disconnect the Client if they are not zero.',
 'SSP': {'UNSUBSCRIBE': {'M': [{'Pre-Condition': [{'Constrain': ['!=',
                                                                 [0, 0, 0, 0]],
                                                   'ParameterName': 'Reserved',
                                                   'Property': 'Value'}],
                                'Specification': [{'Action': 'CCASP',
                                                   'Object': 'Server'}]}]}}},
{'RAW': 'All Topic Names and Topic Filters MUST be at least one character '
        'long.',
 'SSP': {'PUBLISH': {'M': [{'Pre-Condition': [],
                            'Specification': [{'Constrain': ['>=', 1],
                                               'ParameterName': 'Topic',
                                               'Property': 'Length'}]}]},
         'SUBSCRIBE': {'M': [{'Pre-Condition': [],
                              'Specification': [{'Constrain': ['>=', 1],
                                                 'ParameterName': 'Topic',
                                                 'Property': 'Length'}]}]}},
 'confident': 100},
{'RAW': 'Topic Names and Topic Filters MUST NOT include the null character '
        '(Unicode U+0000).',
 'SSP': {'PUBLISH': {'M': [{'Pre-Condition': [],
                            'Specification': [{'Constrain': ['!=', ['\x00']],
                                               'ParameterName': 'Topic',
                                               'Property': 'Value'}]}]},
         'SUBSCRIBE': {'M': [{'Pre-Condition': [],
                              'Specification': [{'Constrain': ['!=', ['\x00']],
                                                 'ParameterName': 'Topic',
                                                 'Property': 'Value'}]}]}},
 'confident': 100},
{'Confident': 100,
 'RAW': 'Unless stated otherwise, if either the Server or Client encounters a '
        'protocol violation, it MUST close the Network Connection on which it '
        'received that Control Packet which caused the protocol violation.',
 'SSP': {'CLIENT-SERVER': {'M': [{'Pre-Condition': [],
                                  'Specification': [{'Action': 'CCASP',
                                                     'Object': 'Client'},
                                                    {'Action': 'CCASP',
                                                     'Object': 'Server'}]}]}}},
{'Confident': 100,
 'RAW': 'If the Client or Server encounters a Transient Error while processing '
        'an inbound Control Packet it MUST close the Network Connection on '
        'which it received that Control Packet.',
 'SSP': {'CLIENT-SERVER': {'M': [{'Pre-Condition': [],
                                  'Specification': [{'Action': 'CCASP',
                                                     'Object': 'Client'},
                                                    {'Action': 'CCASP',
                                                     'Object': 'Server'}]}]}}}

]






satisfied_fp = [
{'Confident': 100,
 'RAW': 'The Server MUST respond to the CONNECT Packet with a CONNACK return '
        'code 0x01 (unacceptable protocol level) and then disconnect the '
        'Client if the Protocol Level is not supported by the Server.',
 'SSP': {'CONNECT': {'M': [{'Pre-Condition': [],
                            'Specification': [{'Constrain': ['=', '0x01'],
                                               'ParameterName': 'ReturnCode',
                                               'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'If the Client supplies a zero-byte ClientId with CleanSession set to '
        '0, the Server MUST respond to the CONNECT Packet with a CONNACK '
        'return code 0x02 (Identifier rejected) and then close the Network '
        'Connection.',
 'SSP': {'CONNECT': {'M': [{'Pre-Condition': [{'Constrain': ['=', 0],
                                               'ParameterName': 'ClientId',
                                               'Property': 'Length'},
                                              {'Constrain': ['=', 0],
                                               'ParameterName': 'CleanStart',
                                               'Property': 'Value'}],
                            'Specification': [{'Constrain': ['=', '0x02'],
                                               'ParameterName': 'ReturnCode',
                                               'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'A PUBLISH Packet MUST NOT have both QoS bits set to 1. If a Server or '
        'Client receives a PUBLISH Packet which has both QoS bits set to 1 it '
        'MUST close the Network Connection.',
 'SSP': {'PUBLISH': {'M': [{'Pre-Condition': [{'Constrain': ['=', 1],
                                               'ParameterName': 'Qos',
                                               'Property': 'Value'}],
                            'Specification': [{'Constrain': ['!=', 1],
                                               'ParameterName': 'Qos',
                                               'Property': 'Value'}]},
                           {'Pre-Condition': [{'Constrain': ['=', 2],
                                               'ParameterName': 'Qos',
                                               'Property': 'Value'}],
                            'Specification': [{'Constrain': ['!=', 2],
                                               'ParameterName': 'Qos',
                                               'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'Bits 3,2,1 and 0 of the fixed header in the PUBREL Control Packet are '
        'reserved and MUST be set to 0,0,1 and 0 respectively. The Server MUST '
        'treat any other value as malformed and close the Network Connection.',
 'SSP': {'PUBREL': {'M': [{'Pre-Condition': [],
                           'Specification': [{'Constrain': ['=', [0, 0, 1, 0]],
                                              'ParameterName': 'Reserved',
                                              'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'Bits 3,2,1 and 0 of the fixed header of the SUBSCRIBE Control Packet '
        'are reserved and MUST be set to 0,0,1 and 0 respectively. The Server '
        'MUST treat any other value as malformed and close the Network '
        'Connection.',
 'SSP': {'SUBSCRIBE': {'M': [{'Pre-Condition': [],
                              'Specification': [{'Constrain': ['=',
                                                               [0, 0, 1, 0]],
                                                 'ParameterName': 'Reserved',
                                                 'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'Bits 3,2,1 and 0 of the fixed header of the UNSUBSCRIBE Control '
        'Packet are reserved and MUST be set to 0,0,1 and 0 respectively. The '
        'Server MUST treat any other value as malformed and close the Network '
        'Connection.',
 'SSP': {'UNSUBSCRIBE': {'M': [{'Pre-Condition': [],
                                'Specification': [{'Constrain': ['=',
                                                                 [0, 0, 1, 0]],
                                                   'ParameterName': 'Reserved',
                                                   'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'After sending a DISCONNECT Packet the Client MUST NOT send any more '
        'Control Packets on that Network Connection.',
 'SSP': {'DISCONNECT': {'M': [{'Pre-Condition': [],
                               'Specification': [{'Action': 'NONE',
                                                  'Object': 'Client'}]}]}}},
{'Confident': 100,
 'RAW': 'When it re-sends any PUBLISH packets, it MUST re-send them in the '
        'order in which the original PUBLISH packets were sent (this applies '
        'to QoS 1 and QoS 2 messages).',
 'SSP': {'PUBLISH': {'M': [{'Pre-Condition': [{'Constrain': ['!=', 0],
                                               'ParameterName': 'Qos',
                                               'Property': 'Value'}],
                            'Specification': []}]}}},
{'Confident': 100,
 'RAW': 'Client MUST send PUBACK packets in the order in which the '
        'corresponding PUBLISH packets were received (QoS 1 messages).',
 'SSP': {'PUBACK': {'M': [{'Pre-Condition': [{'Constrain': ['=', 1],
                                              'ParameterName': 'Qos',
                                              'Property': 'Value'}],
                           'Specification': []}]}}},
{'Confident': 100,
 'RAW': 'Client MUST send PUBREC packets in the order in which the '
        'corresponding PUBLISH packets were received (QoS 2 messages).',
 'SSP': {'PUBREC': {'M': [{'Pre-Condition': [{'Constrain': ['=', 2],
                                              'ParameterName': 'Qos',
                                              'Property': 'Value'}],
                           'Specification': []}]}}},
{'Confident': 100,
 'RAW': 'Client MUST send PUBREL packets in the order in which the '
        'corresponding PUBREC packets were received (QoS 2 messages).',
 'SSP': {'PUBREL': {'M': [{'Pre-Condition': [{'Constrain': ['=', 2],
                                              'ParameterName': 'Qos',
                                              'Property': 'Value'}],
                           'Specification': []}]}}},
{'Confident': 100,
 'RAW': 'If the Client or Server encounters a Transient Error while processing '
        'an inbound Control Packet it MUST close the Network Connection on '
        'which it received that Control Packet.',
 'SSP': {'CLIENT-SERVER': {'M': [{'Pre-Condition': [],
                                  'Specification': [{'Action': 'CCASP',
                                                     'Object': 'Client'},
                                                    {'Action': 'CCASP',
                                                     'Object': 'Server'}]}]}}}
]


pre_no_speci = [
{'Confident': 100,
 'RAW': 'If the Server rejects the ClientId it MUST respond to the CONNECT '
        'Packet with a CONNACK return code 0x02 (Identifier rejected) and then '
        'close the Network Connection.',
 'SSP': {'CONNECT': {'M': [{'Pre-Condition': [{'Constrain': ['=', '0x02'],
                                               'ParameterName': 'ReturnCode',
                                               'Property': 'Value'}],
                            'Specification': []}]}}},
{'Confident': 100,
 'RAW': 'If the Server rejects the CONNECT, it MUST NOT process any data sent '
        'by the Client after the CONNECT Packet.',
 'SSP': {'CONNECT': {'M': [{'Pre-Condition': [{'Constrain': ['!=', 0],
                                               'ParameterName': 'ReturnCode',
                                               'Property': 'Value'}],
                            'Specification': []}]}}},
{'Confident': 100,
 'RAW': 'In the QoS 0 delivery protocol, the Sender · MUST send a PUBLISH '
        'packet with QoS=0, DUP=0.',
 'SSP': {'PUBLISH': {'M': [{'Pre-Condition': [{'Constrain': ['=', 0],
                                               'ParameterName': 'Qos',
                                               'Property': 'Value'},
                                              {'Constrain': ['=', 0],
                                               'ParameterName': 'Dup',
                                               'Property': 'Value'}],
                            'Specification': []}]}}},
{'Confident': 100,
 'RAW': 'When it re-sends any PUBLISH packets, it MUST re-send them in the '
        'order in which the original PUBLISH packets were sent (this applies '
        'to QoS 1 and QoS 2 messages).',
 'SSP': {'PUBLISH': {'M': [{'Pre-Condition': [{'Constrain': ['!=', 0],
                                               'ParameterName': 'Qos',
                                               'Property': 'Value'}],
                            'Specification': []}]}}}
]

unsatisfied_ssp = [
{'Confident': 100,
 'RAW': 'The Server MUST process a second CONNECT Packet sent from a Client as '
        'a protocol violation and disconnect the Client.',
 'SSP': {'CLIENT-SERVER': {'M': [{'Pre-Condition': [{'Packet': ['CONNECT',
                                                                'CONNECT']}],
                                  'Specification': [{'Action': 'CCASP',
                                                     'Object': 'Server'}]},
                                 {}]}}}
]

constraint_unsatisfied_ssp = [
{'RAW': 'The Topic Name in the PUBLISH Packet MUST NOT contain wildcard '
        'characters.',
 'SSP': {'PUBLISH': {'M': [{'Pre-Condition': [],
                            'Specification': [{'Constrain': ['WC',
                                                             [],
                                                             ['+', '#', '$']],
                                               'ParameterName': 'Topic',
                                               'Property': 'Value'}]}]}},
 'confident': 100},
{'Confident': 100,
 'RAW': 'The wildcard characters can be used in Topic Filters, but MUST NOT be '
        'used within a Topic Name.',
 'SSP': {'PUBLISH': {'M': [{'Pre-Condition': [],
                            'Specification': [{'Constrain': ['WC',
                                                             ['+', '#', '$'],
                                                             []],
                                               'ParameterName': 'Topic',
                                               'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'The multi-level wildcard character MUST be specified either on its '
        'own or following a topic level separator. In either case it MUST be '
        'the last character specified in the Topic Filter.',
 'SSP': {'SUBSCRIBE': {'M': [{'Pre-Condition': [],
                              'Specification': [{'Constrain': ['WC',
                                                               ['#'],
                                                               [],
                                                               ['/']],
                                                 'ParameterName': 'Topic',
                                                 'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'The single-level wildcard can be used at any level in the Topic '
        'Filter, including first and last levels. Where it is used it MUST '
        'occupy an entire level of the filter.',
 'SSP': {'SUBSCRIBE': {'M': [{'Pre-Condition': [],
                              'Specification': [{'Constrain': ['WC',
                                                               ['+'],
                                                               [],
                                                               []],
                                                 'ParameterName': 'Topic',
                                                 'Property': 'Value'}]}]}}},
{'Confident': 100,
 'RAW': 'The Server MUST NOT match Topic Filters starting with a wildcard '
        'character (# or +) with Topic Names beginning with a $ character.',
 'SSP': {'SUBSCRIBE': {'M': [{'Pre-Condition': [{'Constrain': ['WC',
                                                               ['#', '+'],
                                                               ['$', '/']],
                                                 'ParameterName': 'Topic',
                                                 'Property': 'Value'}],
                              'Specification': []}]}}}
]
