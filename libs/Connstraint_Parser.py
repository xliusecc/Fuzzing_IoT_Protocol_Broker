import json

def parse_json(json_file_path):
    json_obj = json.load(open(json_file_path))
    return json_obj

# print(len(parse_json('../sequence_constraint.json')))
# print(len(parse_json('../parameter_constraint.json')))

def parameter_constraints_parser(json_obj):
    constraints = []
    for constraint in json_obj:
        constraints.append(constraint)
    return constraints

def parse_packet_info(json_obj):
    packet_info = {}
