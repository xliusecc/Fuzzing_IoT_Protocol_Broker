import requests
from bs4 import BeautifulSoup

def mqtt_spider():
    # 用于爬取的URL
    # url = "http://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html"
    url = "https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html"
    # 发起GET请求获取网页内容
    response = requests.get(url)
    html_content = response.content

    # 使用BeautifulSoup解析HTML
    soup = BeautifulSoup(html_content, "html.parser")

    # 找到所有的<p>标签
    paragraphs = soup.find_all("p")

    # 定义上一个标签的内容作为参考
    previous_tag_content = "This Appendix is non-normative"

    # 遍历所有的<p>标签，找到目标表格
    target_table = None
    for paragraph in paragraphs:
        if previous_tag_content in paragraph.get_text():
            # 找到上一个标签后，目标表格很可能在其后的兄弟元素中
            target_table = paragraph.find_next_sibling("table")
            break

    # 如果找到目标表格，继续提取第二列内容
    # if target_table:
    #     rows = target_table.find_all("tr")
    #     for row in rows:
    #         cells = row.find_all("td")
    #         if len(cells) >= 2:
    #             second_column_content = cells[1].get_text()
    #             print(second_column_content)
    totally_specification = ''
    if target_table:
        rows = target_table.find_all("tr")
        for row in rows[1:]:
            cells = row.find_all("td")
            if len(cells) >= 2:
                second_column_content = ' '.join(cells[1].get_text(separator=" ", strip=True).split())
                print(second_column_content)
                totally_specification += (second_column_content + '\n')
        return totally_specification
    else:
        print("目标表格未找到")
        return None


if __name__ == '__main__':
    with open('../MQTT_V5/Original_Specification/v5_specification.txt', 'a') as spec_fd:
        spec_fd.write(mqtt_spider())
    # print(mqtt_spider())

