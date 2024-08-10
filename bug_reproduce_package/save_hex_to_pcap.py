from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.all import *

def save_as_pcap(raw, file_name):

    # 创建pcap数据包
    # mqtt_binary = bytes.fromhex(raw)
    packet = Ether() / IP() / TCP(sport=1883, dport=12345, flags="P") / Raw(load=raw)

    # 写入pcap文件
    try:
        wrpcap("{}.pcap".format(file_name), packet, append=False)
    except Exception:
        with open('{}.txt'.format(file_name), 'w') as f:
            f.write(str(raw))
        with open('{}.pcaptxt'.format(file_name), 'w') as f:
            f.write(str(packet))

if __name__ == '__main__':
    # 读取命令行参数
    try:
        pkt_raw = sys.argv[1]
        file_name = sys.argv[2]
    except Exception:
        print("Usage: python3 save_as_pcap.py <pkt_raw> <file_name>")
        sys.exit(1)

    save_as_pcap(pkt_raw, file_name)