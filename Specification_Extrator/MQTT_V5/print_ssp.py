import json
from conversion_global_setting import response_file_name

# 从文件中读取JSON数据
for index in range(1, 9):
    with open(f"{response_file_name}_0{index}.json", "r") as json_file:
        json_data = json.load(json_file)
    print(json_data['choices'][0]['message']['content'])
