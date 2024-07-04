import matplotlib
import pandas as pd
import matplotlib.pyplot as plt
# from matplotlib.cm import get_cmap

matplotlib.use('Agg')

# 定义表格数据
data = {
    'PacketName': ['CONNECT', 'CONNECT', 'CONNECT', 'CONNECT', 'CONNECT', 'CONNECT', 'CONNECT',
                   'PUBLISH', 'PUBLISH', 'PUBLISH', 'PUBLISH', 'PUBLISH', 'SUBSCRIBE', 'SUBSCRIBE', 'SUBSCRIBE',
                   'SUBSCRIBE', 'SUBSCRIBE', 'SUBSCRIBE', 'UNSUBSCRIBE', 'UNSUBSCRIBE', 'UNSUBSCRIBE'],
    'Parameter Name': ['ClientId', 'WillFlag', 'Clenstart', 'Reserved', 'WillTopic', 'WillMsg',
                       'WillQos', 'Msg', 'Topic', 'QoS', 'RetainFlag', 'DupFlag', 'Topic', 'QoS', 'TopicNums',
                       'NoLocalFlag', 'RetainAsPublish', 'RetainHandling', 'Topic', 'QoS', 'TopicNums'],
    'Normal Response Rate': [67, 0, 0, 0, 44.1, 56.3, 0, 79.2, 46.6, 0, 0, 99.7, 42.9, 0, 0, 99.6, 99.7, 99.7, 45.3,
                             99.7, 0],
    'Generation Failure /Socket Error Rate': [15.1, 100, 100, 100, 19.8, 18.8, 100, 20.8, 21.3, 100, 100, 0.3, 20.2,
                                              100, 100, 0.4, 0.3, 0.3, 19.5, 0.3, 100],
    'Abnormal Response Rate': [17.9, 0, 0, 0, 36.1, 24.9, 0, 0, 32.2, 0, 0, 0, 37.0, 0, 0, 0, 0, 0, 35.2, 0, 0]
}

# 创建 DataFrame
df = pd.DataFrame(data)

# 定义数据包名称
packet_names = ['CONNECT', 'PUBLISH', 'SUBSCRIBE', 'UNSUBSCRIBE']

# 计算每张图的宽度比例
width_ratios = [df[df['PacketName'] == packet]['Parameter Name'].nunique() for packet in packet_names]

# # 调整第四张图的宽度比例，使其容纳图例
# width_ratios[-1] *= 1.5
# # 调整第三张图的宽度比例，使其容纳图例
# width_ratios[-2] *= 1.5

# 调整整个图表的宽度，以确保最后一张图表有足够的空间容纳图例
fig_width = 20  # 初始图表宽度
fig_width += 10  # 增加宽度以容纳图例

# 设置自定义配色方案
# colors = get_cmap('Set2').colors
colors = matplotlib.colormaps["Set2"].colors
plt.rc('axes', prop_cycle=(plt.cycler('color', colors)))

# 创建图表
# fig, axes = plt.subplots(1, 4, figsize=(20, 6), sharey=True, gridspec_kw={'width_ratios': width_ratios})
fig, axes = plt.subplots(1, 4, figsize=(fig_width, 8), sharey=True, gridspec_kw={'width_ratios': width_ratios})

for idx, packet in enumerate(packet_names):
    df_packet = df[df['PacketName'] == packet]
    parameters = df_packet['Parameter Name'].unique()

    index = range(len(parameters))
    bar_width = 0.2

    for i, response_type in enumerate(
            ['Normal Response Rate', 'Generation Failure /Socket Error Rate', 'Abnormal Response Rate']):
        values = [df_packet[df_packet['Parameter Name'] == param][response_type].values[0] for param in parameters]
        bars = axes[idx].bar([p + bar_width * i for p in index], values, bar_width, label=response_type)

        # 在柱子上显示具体的数值
        for bar in bars:
            height = bar.get_height()
            axes[idx].annotate(f'{height:.1f}%',
                               xy=(bar.get_x() + bar.get_width() / 2, height),
                               xytext=(0, 3),  # 3 points vertical offset
                               textcoords="offset points",
                               ha='center', va='bottom')

    axes[idx].set_xlabel('Parameters')
    axes[idx].set_title(f'{packet} Response Rates by Parameter')
    axes[idx].set_xticks([p + bar_width for p in index])
    axes[idx].set_xticklabels(parameters)
    axes[idx].legend()

# 设置共享的y轴标签
fig.text(0.02, 0.90, 'Percentage', va='center', rotation='vertical', transform=fig.transFigure)

plt.tight_layout()
plt.subplots_adjust(wspace=0.2)

plt.savefig(f'bar_chart.pdf')
plt.close()

# plt.show()