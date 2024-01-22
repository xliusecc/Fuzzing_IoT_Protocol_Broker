# import binascii
# pro = b'\x11\x9f\x9a\x06L!3Y"\x8b\x1d&\x00\t8fNJH7I62\x00\x07HJwUxuL\'\xaa\xd2Z\xc1'
# prob_value = pro.decode(errors='ignore')
# print(len(pro))
# print(prob_value)

from libs.IPM_Packet import *

if __name__ == "__main__":
    # 创建状态机
    my_state_machine = Basic_Phase_Model()

    # 添加状态和转换
    my_state_machine.add_state("MQTT_PUBLISH", MQTT_PUBLISH)
    my_state_machine.add_state("MQTT_PUBACK", MQTT_PUBACK)
    my_state_machine.add_transition("MQTT_PUBLISH", "MQTT_PUBACK", "Trigger1")

    # 设置初始状态
    # my_state_machine.set_state("MQTT_PUBLISH")

    # 触发转换
    # my_state_machine.trigger("Trigger1")

    # 生成.dot文件
    my_state_machine.generate_dot_file('state_machine1')