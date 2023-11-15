import stanza
from spider import mqtt_spider
import pprint

nlp = stanza.Pipeline(lang='en', processors='tokenize,ner')
doc = nlp(mqtt_spider())
entity_name_dict = {}
for sent in doc.sentences:
    for ent in sent.ents:
        if ent.type not in entity_name_dict:
            entity_name_dict[ent.type] = dict()
        if ent.text not in entity_name_dict[ent.type]:
            entity_name_dict[ent.type][ent.text] = 1
        else:
            entity_name_dict[ent.type][ent.text] += 1
        # entity_name_dict[ent.type].add(ent.text)
pprint.pprint(entity_name_dict)
# print(*[f'entity: {ent.text}\ttype: {ent.type}' for sent in doc.sentences for ent in sent.ents], sep='\n')
