import subprocess
import json
from pprint import pprint


def decode_mqtt_packet(hex_string=None):
    # try:
    process = subprocess.Popen(
        ['node', './mqtt_decoder/mqtt_decoder_codec.js'],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True)

    # hexString = "10fa0100044d51545405569aab5a15000c6276464247354736666575681600157a723074366c594b4f45576c3453496e4d483565541701190026001b4154746c4b7a4f6959566c72556669314f704c534170665842796a000a63636e7a594b51715033272fdf037a0001415f08000f4f58556c533879493059446c376a77090018d60eff2cdba7222fa5d048973de6c1b7c25ecaa4aaee8c2326000f5648523967754251714c3779544d43001e32383671324e6153324150787277664a4b61436e5a776d534b397a465a51001b75676436315a655a59344339696153513773724c434a5a4b546139000c634d55667a4373785538517700054c46546565"
    print(process.poll())
    # input_data = {"hexString": hex_string}
    # json_input_data = json.dumps(input_data)
    output, _ = process.communicate(input=hex_string)
    # output = process.stdout.read()
    print("output: ", output)
    print(type(output))
    print("error: ", _)
    result = json.loads(output)

    return result
    # result = json.loads(output)
    # print(result)
    # return result.get('packet')
    # except Exception as e:
    #     print(f"Error decoding MQTT packet: {str(e)}")
    #     return None


if __name__ == '__main__':
    # hex_string = "104400044d51545404d6baf2000566616k653100112f646576696365732f6d652f737461746500096920616d207465737400057465737431000c7465737470617373776f7264"
    decoded_packet = decode_mqtt_packet()

    if decoded_packet:
        print("Decoded MQTT Packet:")
        pprint(decoded_packet)
    else:
        print("Failed to decode MQTT Packet")
