import json

# 从文件中读取JSON数据
with open("GPT_Response/consersation_response_gpt4_04.json", "r") as json_file:
    json_data = json.load(json_file)

print(json_data['choices'][0]['message']['content'])
