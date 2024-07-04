import matplotlib
import matplotlib.pyplot as plt
import numpy as np

matplotlib.use('Agg')

import pandas as pd

# 定义表格数据
data = {
    'PacketName': ['CONNECT', 'CONNECT', 'CONNECT', 'CONNECT', 'CONNECT', 'CONNECT', 'CONNECT', 'CONNECT', 'CONNECT',
                   'PUBLISH', 'PUBLISH', 'PUBLISH', 'PUBLISH', 'PUBLISH', 'SUBSCRIBE', 'SUBSCRIBE', 'SUBSCRIBE',
                   'SUBSCRIBE', 'SUBSCRIBE', 'SUBSCRIBE', 'SUBSCRIBE', 'UNSUBSCRIBE', 'UNSUBSCRIBE', 'UNSUBSCRIBE'],
    'Parameter Name': ['ClientId', 'WillFlag', 'WillFlag', 'WillFlag', 'Clenstart', 'Reserved', 'WillTopic', 'WillMsg',
                       'WillQos', 'Msg', 'Topic', 'Qos', 'RetainFlag', 'DupFlag', 'Topic', 'Qos', 'TopicNums',
                       'NoLocalFlag', 'RetainAsPublish', 'RetainHandling', 'Topic', 'Topic', 'Qos', 'TopicNums'],
    'Normal Response Rate': [67, 0, 0, 0, 0, 0, 44.1, 56.3, 0, 79.2, 46.6, 0, 0, 99.7, 42.9, 0, 0, 99.6, 99.7, 99.7,
                             45.3, 99.7, 0, 0],
    'Generation Failure /Socket Error Rate': [15.1, 100, 100, 100, 100, 100, 100, 19.8, 18.8, 100, 20.8, 21.3, 100, 100,
                                              0.3, 20.2, 100, 100, 0.4, 0.3, 0.3, 19.5, 0.3, 0.3],
    'Abnormal Response Rate': [17.9, 0, 0, 0, 0, 0, 36.1, 24.9, 0, 0, 32.2, 0, 0, 0, 37.0, 0, 0, 0, 0, 0, 35.2, 0, 0, 0]
}

# 创建 DataFrame
df = pd.DataFrame(data)

# 定义数据包名称
packet_names = ['CONNECT', 'PUBLISH', 'SUBSCRIBE', 'UNSUBSCRIBE']

for packet in packet_names:
    df_packet = df[df['PacketName'] == packet]
    parameters = df_packet['Parameter Name'].unique()

    fig, ax = plt.subplots(figsize=(10, 6))
    index = range(len(parameters))
    bar_width = 0.2

    for i, response_type in enumerate(
            ['Normal Response Rate', 'Generation Failure /Socket Error Rate', 'Abnormal Response Rate']):
        values = [df_packet[df_packet['Parameter Name'] == param][response_type].values[0] for param in parameters]
        bars = ax.bar([p + bar_width * i for p in index], values, bar_width, label=response_type)

        # 在柱子上显示具体的数值
        for bar in bars:
            height = bar.get_height()
            ax.annotate(f'{height:.1f}%',
                        xy=(bar.get_x() + bar.get_width() / 2, height),
                        xytext=(0, 3),  # 3 points vertical offset
                        textcoords="offset points",
                        ha='center', va='bottom')

    ax.set_xlabel('Parameters')
    ax.set_ylabel('Percentage')
    ax.set_title(f'{packet} Response Rates by Parameter')
    ax.set_xticks([p + bar_width for p in index])
    ax.set_xticklabels(parameters)
    ax.legend()

    plt.savefig(f'{packet}_bar_chart.png')
    plt.close()

    # plt.tight_layout()
    # plt.show()