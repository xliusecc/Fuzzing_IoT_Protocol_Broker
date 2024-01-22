import requests
import json
import os
from openai import OpenAI
from conversion_global_setting import model_name, response_file_name
from pprint import pprint

# os.environ["http_proxy"] = "http://127.0.0.1:7890"
# os.environ["https_proxy"] = "http://127.0.0.1:7890"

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
        # url = "https://gateway.ai.cloudflare.com/e9c400fce33ad0a6069278ac9455308e/open-ai/openai/v1/chat/completions"
        headers = {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer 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',
          'Connection': 'close'
        }

    with open('prompt_for_GPT.txt') as prompt_fd:
        prompt = prompt_fd.read()

    with open('./Original_Specification/v5_filtered_specification.txt') as spec_fd:
    # spec = spec_fd.read()
        # 每次从spec_fd中读取25行，并将其加入列表，一直到spec_fd中没有行可读
        specs = []
        spec_index = 0
        spec_str = ""
        while True:
            line = spec_fd.readline()
            if not line:
                specs.append(spec_str)
                break
            spec_str += line
            spec_index += 1
            if spec_index % 25 == 0:
                specs.append(spec_str)
                spec_str = ""
            # batch = [spec_fd.readline().strip() for _ in range(25)]
            # if not batch:
            #     break  # 文件读取完毕
            # specs.append(batch)
            # lines = spec_fd.readlines(25)
            # if not lines:
            #     break
            # specs.append(lines)

    # user_specification = f'```{spec}```'
    system_prompt = f'```{prompt}```'

    index = 1

    for spec in specs:
        user_specification = f'```{spec}```'
        print("")
        data = {
            "model": model_name,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_specification}]
            # "response_format": { "type": "json_object" }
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
        # client = OpenAI(
        #     api_key = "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"
        # )
        # completion = client.chat.completions.create(
        #     model= model_name,
        #     messages= [
        #         {"role": "system", "content": system_prompt},
        #         {"role": "user", "content": user_specification}]
        # )

        response = requests.post(url, headers=headers, json=data)

        print("Status Code", response.status_code)
        # print("JSON Response ", response.json())
        # print("Status Code", "Round....")

        # 将JSON响应内容写入文件
        with open(f"{response_file_name}_0{index}.json", 'w', encoding='utf-8', errors='ignore') as file:
            # json.dump(completion.choices[0].message, file, ensure_ascii=False, indent=4)
            json.dump(response.json(), file, ensure_ascii=False, indent=4)
            # file.write(response.text)
            # response.json()
        print("JSON内容已写入文件...")
        index += 1
    
    print("conversion done!")

if __name__ == "__main__":
    Access_OpenAI("openai")
