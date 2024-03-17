from libs.IPM_Packet import MQTT_Interprocedual

def construct_packet(ipm_obj=MQTT_Interprocedual().build_interprocedual_model()):
    trigger_obj_list = ipm_obj.generate_mqtt_sequence()
    for trigger_obj in trigger_obj_list:
        constraint = trigger_obj.constraint


if __name__ == "__main__":
    IPM = MQTT_Interprocedual().build_interprocedual_model()
