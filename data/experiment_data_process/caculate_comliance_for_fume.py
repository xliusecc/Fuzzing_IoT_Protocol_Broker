import csv
import ast
import re

# 读取CSV文件
file_path = '../compliance_response/response_log_fume.csv'
bytearrays = []

with open(file_path, newline='', encoding='utf-8') as csvfile:
    reader = csv.reader(csvfile)
    for row in reader:
        # 提取第二列内容
        bytearray_str = row[1]
        # 正则表达式提取bytearray部分
        match = re.search(r'bytearray\((.*)\)', bytearray_str)
        if match:
            bytearrays.append(match.group(1))

# 转换为十六进制字符串
hex_strings = []
for byte_str in bytearrays:
    # 将字符串中的字节序列转换为bytearray
    try:
        byte_arr = eval(f"bytearray({byte_str})")
        # 转换为hex字符串
        hex_str = byte_arr.hex()
        hex_strings.append(hex_str)
    except Exception as e:
        print(f"Failed to parse bytearray: {byte_str} with error {e}")

# 输出结果
for i, hex_str in enumerate(hex_strings, 1):
    print(f"{i}: {hex_str}")