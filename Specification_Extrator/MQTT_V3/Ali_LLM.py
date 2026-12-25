import dashscope
from dashscope import Generation
from http import HTTPStatus
import json

dashscope.api_key = "YOUR_DASHSCOPE_API_KEY"
with open('specification.txt') as specification_fd:
    specification = specification_fd.read()
with open('prompt.txt') as prompt_fd:
    prompt = prompt_fd.read()
Input = f'```{prompt}\n Here are specifications you should process:\n{specification}```'

response=Generation.call(
    model='qwen-v1',
    prompt=Input
    )

if response.status_code == HTTPStatus.OK:
    print(json.dumps(response.output, indent=4, ensure_ascii=False))
else:
    print('Code: %d, status: %s, message: %s' % (response.status_code, response.code, response.message))
