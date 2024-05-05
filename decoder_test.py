from mqtt_decoder.mqtt_decoder import MQTT_Decoder

# pkt = "203500003222000a1200296175746f2d34374442333341422d414241432d443634372d423333342d363732334230313235313645210014"
# pkt = "200900000622000a210014"
pkt = "e00181"
decoder = MQTT_Decoder(pkt, protocol_version=5).compare_packet_with_constraint(1)
print(decoder)