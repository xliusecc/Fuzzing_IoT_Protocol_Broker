import requests
import json

def Access_OpenAI(server="api2d"):
    if server == "api2d":
        url = "https://openai.api2d.net/v1/chat/completions"
        headers = {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer fk195208-yf1fRKrpEX7OQyvN3NaOEfMQTWpu23YP',  # <-- 把 fkxxxxx 替换成你自己的 Forward Key，注意前面的 Bearer 要保留，并且和 Key 中间有一个空格。
          'x-api2d-no-cache': '1'
        }
    elif server == "openai":
        url = "https://api.openai.com/v1/chat/completions"
        headers = {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer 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'
        }

    with open('user_input_specification.txt') as spec_fd:
        spec = spec_fd.read()

    with open('prompt_for_GPT.txt') as prompt_fd:
        prompt = prompt_fd.read()

    user_specification = f'```{spec}```'
    system_prompt = f'```{prompt}```'

    data = {
      "model": "gpt-4",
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
    with open('GPT_Response/consersation_response_gpt4_04.json', 'w', encoding='utf-8', errors='ignore') as file:
        json.dump(response.json(), file, ensure_ascii=False, indent=4)
        # file.write(response.text)
        # response.json()
    print("JSON内容已写入文件")

if __name__ == "__main__":
    Access_OpenAI("openai")
