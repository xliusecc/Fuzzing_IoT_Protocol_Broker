import matplotlib
import pandas as pd
import matplotlib.pyplot as plt

matplotlib.use('Agg')

# 定义表格数据
data = {
    'PacketName': ['CONNECT', 'CONNECT', 'CONNECT', 'CONNECT', 'CONNECT', 'CONNECT', 'CONNECT',
                   'PUBLISH', 'PUBLISH', 'PUBLISH', 'PUBLISH', 'PUBLISH', 'SUBSCRIBE', 'SUBSCRIBE', 'SUBSCRIBE',
                   'SUBSCRIBE', 'SUBSCRIBE', 'SUBSCRIBE', 'UNSUBSCRIBE', 'UNSUBSCRIBE', 'UNSUBSCRIBE'],
    'Parameter Name': ['ClientId', 'WillFlag', 'Clenstart', 'Reserved', 'WillTopic', 'WillMsg',
                       'WillQos', 'Msg', 'Topic', 'QoS', 'RetainFlag', 'DupFlag', 'Topic', 'QoS', 'TopicNums',
                       'NoLocalFlag', 'RetainAsPublish', 'RetainHandling', 'Topic', 'QoS', 'TopicNums'],
    'Normal Response Rate': [67, 0, 0, 0, 44.1, 56.3, 0, 79.2, 46.6, 0, 0, 99.7, 42.9, 0, 55, 0.04, 0.03, 0.03, 45.3,
                             0, 52],
    'Generation Failure /Socket Error Rate': [15.1, 100, 100, 100, 19.8, 18.8, 100, 20.8, 21.3, 100, 100, 99.7, 20.2,
                                              100, 23.2, 99.6, 99.7, 99.7, 19.5, 100, 25.3],
    'Abnormal Response Rate': [17.9, 0, 0, 0, 36.1, 24.9, 0, 0, 32.2, 0, 0, 0, 37.0, 0, 21.8, 0, 0, 0, 35.2, 0, 22.7]
}

# 创建 DataFrame
df = pd.DataFrame(data)

# 定义数据包名称
packet_names = ['CONNECT', 'PUBLISH', 'SUBSCRIBE', 'UNSUBSCRIBE']

# 计算每张图的宽度比例
width_ratios = [df[df['PacketName'] == packet]['Parameter Name'].nunique() for packet in packet_names]

# 调整整个图表的宽度和高度
fig_width = 24  # 增加宽度
fig_height = 7  # 减少高度

# 设置自定义配色方案
colors = matplotlib.colormaps["Set2"].colors
plt.rc('axes', prop_cycle=(plt.cycler('color', colors)))

# 设置全局字体大小
plt.rcParams.update({'font.size': 16})  # 增大字体

# 创建图表
fig, axes = plt.subplots(1, 4, figsize=(fig_width, fig_height), sharey=True, gridspec_kw={'width_ratios': width_ratios})

# 设置柱形图宽度
bar_width = 0.25

for idx, packet in enumerate(packet_names):
    df_packet = df[df['PacketName'] == packet]
    parameters = df_packet['Parameter Name'].unique()

    index = range(len(parameters))

    # 存储前一个柱子的高度
    prev_height = None

    for i, response_type in enumerate(
            ['Normal Response Rate', 'Generation Failure /Socket Error Rate', 'Abnormal Response Rate']):
        values = [df_packet[df_packet['Parameter Name'] == param][response_type].values[0] for param in parameters]
        bars = axes[idx].bar([p + bar_width * i for p in index], values, bar_width, label=response_type)

        # 在柱子上显示具体的数值，增加精度并调整字体大小
        for bar in bars:
            height = bar.get_height()

            # 默认的偏移量
            offset = 10

            # 检测与之前的柱子高度是否接近（差值小于 1%），并且避免与上一个标注重叠
            if prev_height is not None and abs(height - prev_height) < 1:
                offset = -2  # 当前柱子向下偏移

            axes[idx].annotate(f'{height:.1f}%',
                               xy=(bar.get_x() + bar.get_width() / 2, height),
                               xytext=(0, offset),  # 增加垂直偏移量
                               textcoords="offset points",
                               ha='center', va='bottom', fontsize=12)  # 调整字体大小

            # 更新前一个柱子的高度
            prev_height = height

    axes[idx].set_title(f'{packet}', fontsize=16)
    # 设置X轴标签
    axes[idx].set_xticks([p + bar_width for p in index])
    axes[idx].set_xticklabels(parameters, fontsize=14, rotation=30, ha='right')  # 适当减少旋转角度

# 设置共享的y轴标签
fig.text(0.02, 0.5, 'Proportion of Different Response (%).', va='center', rotation='vertical', fontsize=18)

# 设置统一的横轴标签
fig.text(0.5, 0.05, 'Fields across Different Packet.', ha='center', fontsize=18)

# 手动定义图例，调整到图表顶部，确保显示
legend_labels = ['Normal Response Rate', 'Generation Failure /Socket Error Rate', 'Abnormal Response Rate']
legend_handles = [plt.Rectangle((0, 0), 1, 1, color=colors[i]) for i in range(len(legend_labels))]
fig.legend(legend_handles, legend_labels, loc='upper center', bbox_to_anchor=(0.75, 1), ncol=3, fontsize=14)

# 调整纵轴范围以缩短纵轴
axes[0].set_ylim(0, 110)  # 将纵轴限制在0到110之间，确保数据完整显示

# 调整布局和间距，使四张图靠得更近
plt.tight_layout(rect=[0.025, 0.05, 1, 0.95])  # 调整布局，避免标签重叠
plt.subplots_adjust(wspace=0.1, hspace=0.2)  # 缩小wspace让图之间更紧凑

# 保存为高分辨率图片
plt.savefig('bar_chart.pdf', dpi=300)  # 设置DPI为300
plt.close()