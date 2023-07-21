from libs.gen_template import *
from pydot import Graph
# generator = TemplateGenerator()
# packets = generator.read_capture()
# templates = generator.create_templates(packets)
# generator.save_to_disk(templates)

from pprint import pprint

# generator = TemplateGenerator()
# packets = generator.read_capture()
# templates, st = generator.create_templates(packets)
# generator.save_to_disk(templates, st)
#
# reader = TemplateReader()
# templates, state_template = reader.readTeamplates()
#
# pprint(len(state_template))

generator = Info_Reader()
mp_yaml = generator.read_mqtt_mpinspector_yaml()
graphs = generator.read_state_machine()

pprint(mp_yaml)
graph_nodes_name = []
for i in graphs[0].get_nodes():
    # print(i)
    # print(i.obj_dict["attributes"])
    graph_nodes_name.append(i.obj_dict['name'])

# print(graph_nodes_name)
# print(graphs[0].get_edges())

# for edge in graphs[0].get_edge('s1', 's1'):
#     print(edge)
#     print(edge.obj_dict["attributes"])

# pprint(mp_yaml)

#获得每个node关联的节点
# for node_name in graph_nodes_name:
#     print('-----------------------------------------------')
#     print(node_name)
#     print(graphs[0].get_edge(node_name, node_name))
#     print(graphs[0].get_node(node_name))
#     print('-----------------------------------------------')

# print(graphs[0].get_node('s0')[0])
#随机选择一个目标节点（包括自己）

#找到所有可以抵达目标node的边，随机选择一条
