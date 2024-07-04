import csv
import numpy as np
from collections import Counter

# 初始化变量
total_rounds = 0
normal_rounds = 0
dos_rounds = 0
normal_round_lengths = []
exception_rounds = []

# 打开CSV文件
with open('../compliance_response/comliance_response_old2_noIPM.csv', 'r') as file:
    reader = csv.reader(file)
    round_data = []
    last_round = 0

    # 遍历CSV文件的每一行
    for row in reader:
        round_number = int(row[0])

        # 如果当前行是新的一轮，则处理上一轮的数据
        if round_number != last_round:
            total_rounds += 1

            # 过滤broker dos后导致的误报
            if round_data and len(round_data) == 1:
                dos_rounds += 1
            # 过滤qos0导致的timeout
            elif round_data and round_data[-1][1] == "timeout" and round_data[-2][1].startswith("b'") and len(round_data[-2][1]) > 3 and len(round_data) > 4:
                normal_rounds += 1
                normal_round_lengths.append(len(round_data))
            # 检查上一轮是否正常完成
            elif round_data and round_data[-1][1] == "b''" and round_data[-2][1] != "b''" and round_data[-2][1].startswith("b'"):
                normal_rounds += 1
                normal_round_lengths.append(len(round_data))
            elif round_data:
                exception_rounds.append((last_round, round_data))

            # 开始新的一轮
            round_data = [(row[1], row[2])]
            last_round = round_number
        else:
            # 将数据添加到当前轮
            round_data.append((row[1], row[2]))

    # 处理最后一轮的数据
    if round_data and round_data[-1][1] == "b''" and round_data[-2][1] != "b''":
        normal_rounds += 1
        normal_round_lengths.append(len(round_data))
    elif round_data:
        exception_rounds.append((last_round, round_data))

# 计算平均数，中位数，众数
average_length = np.mean(normal_round_lengths)
median_length = np.median(normal_round_lengths)
counter = Counter(normal_round_lengths)
mode_length = counter.most_common(1)[0][0]

# 获取最长的正常轮
# max_length = max(normal_round_lengths)


# 打印结果
print("Total rounds:", total_rounds)
print("Normal rounds:", normal_rounds)
print("DoS rounds:", dos_rounds)
print("Exception rounds:", [round for round, _ in exception_rounds])
print("Average length of normal rounds:", average_length)
print("Median length of normal rounds:", median_length)
print("Mode length of normal rounds:", mode_length)
print("Max length of normal rounds:", max(normal_round_lengths))

# 打印异常轮的数据包和响应
# for round, data in exception_rounds:
#     print("Round:", round)
#     for packet, response in data:
#         print("Packet:", packet)
#         print("Response:", response)