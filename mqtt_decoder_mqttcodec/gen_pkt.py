from libs.mutate_space_manager import MQTT_Mutate_Space
import sys   #导入sys模块
sys.path.append("..")
from libs import config
config = config.config
# mqtt_broker_cmd = config['Fuzzer']['MQTT_Broker_CMD']

pkt = MQTT_Mutate_Space("CONNECT").transfor_to_packet()

print(pkt)
