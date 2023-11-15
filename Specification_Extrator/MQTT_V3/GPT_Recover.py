import requests
import json

url = "https://openai.api2d.net/v1/chat/completions"

headers = {
  'Content-Type': 'application/json',
  'Authorization': 'Bearer fk195208-yf1fRKrpEX7OQyvN3NaOEfMQTWpu23YP' # <-- 把 fkxxxxx 替换成你自己的 Forward Key，注意前面的 Bearer 要保留，并且和 Key 中间有一个空格。
}

with open('constraint_fix_ssp.txt') as spec_fd:
    spec = spec_fd.read()
with open('recover_prompt.txt') as prompt_fd:
    prompt = prompt_fd.read()

user_specification = f'```{spec}```'
system_prompt = f'```{prompt}```'

data = {
  "model": "gpt-3.5-turbo-16k",
  "messages": [
      {"role": "system", "content": system_prompt},
      {"role": "user", "content": user_specification}]
}

# function = [
#     {
#         "name": "convert_specification",
#         "describe": "",
#         "parameters": {
#             "type": "object",
#             "properties": {
#                 "RAW": {
#                     "type": "string",
#                     "describe": ""
#                 },
#                 "SSP": {
#                     "type": "object",
#                     "describe": "",
#
#                 }
#             }
#         }
#     }
# ]

response = requests.post(url, headers=headers, json=data)

print("Status Code", response.status_code)
# print("JSON Response ", response.json())

# 将JSON响应内容写入文件
with open('gpt_response/response_recover_constraint_01.json', 'w', encoding='utf-8') as file:
    json.dump(response.json(), file, ensure_ascii=False, indent=4)
print("JSON内容已写入文件 'response.json'。")
