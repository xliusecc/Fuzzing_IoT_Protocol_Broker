live_to_live_edge_lists = []
current_mqtt_state = 's0'

fuzz_count = 0
start_fuzz_time = None
crash_index = 0

time_out_count = 0

tmp_crash_pkts = ''
mqtt_global_mutate_space = []
coap_global_mutate_space = []

total_crash = 0
total_protocol_error = 0
total_dos = 0

current_proc = None

fuzz_mode = None  # MQTT, CoAP, AMQP

dos_count = 0
