# 读取多个多行的csv文件，判断每一行在不同文件中出现的次数

import os
import csv
import sys
import re
import time
import pandas as pd
import numpy as np
from collections import Counter

# def read_csv(file_path):
#     with open(file_path, 'r') as f:
#         reader = csv.reader(f)
#         csv.field_size_limit(1000000)
#         rows = [row for row in reader]
#     return rows

def read_csv(file_path):
    csv.field_size_limit(100000000)
    with open(file_path, 'r') as f:
        reader = csv.reader(f)
        rows = []
        for row in reader:
            if len(row) > 1:
                row[1] = row[1][:99999]
            rows.append(row)
    return rows

def write_csv(file_path, rows):
    with open(file_path, 'w') as f:
        writer = csv.writer(f)
        for row in rows:
            writer.writerow(row)

def caculate_sequence_count(file_path_list):
    sequence_count = Counter()
    for file_path in file_path_list:
        rows = read_csv(file_path)
        for row in rows:
            sequence_count[row[0]] += 1
    return sequence_count

def main():
    file_path_list = [
        './result0.csv',
        './result1.csv',
        './result2.csv',
        './result3.csv',
        './result4.csv',
        './result5.csv',
        './result6.csv',
        './result7.csv',
        './result8.csv',
        './result9.csv'
    ]
    sequence_count = caculate_sequence_count(file_path_list)
    print(sequence_count)

    #将结果按照出现次数排序写入csv文件
    rows = []
    for key, value in sequence_count.items():
        rows.append([key, value])
    rows.sort(key=lambda x: x[1], reverse=True)
    write_csv('./sequence_count.csv', rows)


    # rows = []
    # for key, value in sequence_count.items():
    #     rows.append([key, value])
    # write_csv('./sequence_count.csv', rows)


if __name__ == '__main__':
    main()