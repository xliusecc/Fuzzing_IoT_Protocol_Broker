import configparser
import json

config = configparser.ConfigParser()
config.read('../config.ini')
print('sections:' , ' ' , config.sections())

def read_json(s):
    global config
    config = json.loads(s)
