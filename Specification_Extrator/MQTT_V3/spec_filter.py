# 打开文件以读取内容
with open('v311_specification.txt', 'r') as file:
    # 初始化字典以存储四种类型的行
    filtered_lines = {'Keep Alive': [], 'encoded': [], 'store': [], 'contain': []}
    remaining_lines = []

    # 逐行读取文件内容
    for line in file:
        # 检查行是否包含关键词
        if 'Keep Alive' in line:
            # 如果包含关键词，将其添加到相应类型的行列表中
            filtered_lines['Keep Alive'].append(line)
        elif 'encoded' in line:
            filtered_lines['encoded'].append(line)
        elif 'store' in line:
            filtered_lines['store'].append(line)
        elif 'contain' in line:
            filtered_lines['contain'].append(line)
        else:
            # 如果不包含关键词，将其添加到剩余的行列表中
            remaining_lines.append(line)

# 初始化序号


# 输出四种类型的被过滤的行
for keyword, lines in filtered_lines.items():
    line_number = 1
    print(f"包含'{keyword}'的行：")
    for line in lines:
        print(f"行{line_number}: \n{line}", end='')
        line_number += 1
    print('\n\n')

# 输出剩余的行
print("\n剩余的行：")
line_number = 1
for line in remaining_lines:
    print(f"行{line_number}: \n{line}", end='')
    line_number += 1
