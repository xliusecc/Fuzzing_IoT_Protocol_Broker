import random
from coap_coder.coapthon.messages.message import Message
from coap_coder.coapthon.messages.request import Request
from coap_coder.coapthon.utils import generate_random_token
from coap_coder.coapthon.client.coap import CoAP
from coap_coder.coapthon import defines

from coap_coder.coapthon.layers.blocklayer import BlockLayer
from coap_coder.coapthon.layers.messagelayer import MessageLayer
from coap_coder.coapthon.layers.observelayer import ObserveLayer
from coap_coder.coapthon.layers.requestlayer import RequestLayer
from coap_coder.coapthon.serializer import Serializer

# tp = State_Info_Reader()
# parameters = tp.read_mpinspector_yaml()
class CoAP_Msg:
    def construct_request_path(self, parameters):
        url = parameters['url']
        topic = parameters['topic']
        clientId = "?c=" + parameters['clientId']
        return (url + topic + clientId)


class PUT_CoAP_Msg(CoAP_Msg):
    def __init__(self, parameters):
        self.destination = ('127.0.0.1', 5683)
        # self.path = self.construct_request_path(parameters)
        self.path = parameters['path']
        # print(self.path)
        self.timeout = None
        # self.payload = radamsa_fuzz('payload')
        self.payload = parameters['payload']

    def gen_request(self):
        request = Request()
        request.destination = self.destination
        request.code = defines.Codes.PUT.number
        request.uri_path = self.path
        # request.uri_query = self.path
        request.payload = self.payload
        request.token = generate_random_token(2)
        timeout = self.timeout

        tmp_msg = RequestLayer(self).send_request(request)
        tmp_msg = ObserveLayer().send_request(tmp_msg)
        tmp_msg = BlockLayer().send_request(tmp_msg)
        transaction = MessageLayer(random.randint(1, 65535)).send_request(tmp_msg)
        # print(str(tmp_msg))
        serializer = Serializer()
        raw_message = serializer.serialize(transaction.request)

        return raw_message


class Observe_CoAP_Msg(CoAP_Msg):
    def __init__(self, parameters):
        self.destination = ('127.0.0.1', 5683)
        self.path = self.construct_request_path(parameters)
        # print(self.path)
        self.timeout = None
        # self.payload = radamsa_fuzz('payload')
        # self.payload = parameters['payload']

    def gen_request(self):
        request = Request()
        request.destination = self.destination
        request.code = defines.Codes.GET.number
        request.uri_path = self.path
        request.observe = 0
        # request.uri_query = self.path
        # request.payload = self.payload
        request.token = generate_random_token(2)
        timeout = self.timeout

        tmp_msg = RequestLayer(self).send_request(request)
        tmp_msg = ObserveLayer().send_request(tmp_msg)
        tmp_msg = BlockLayer().send_request(tmp_msg)
        transaction = MessageLayer(random.randint(1, 65535)).send_request(tmp_msg)
        # print(str(tmp_msg))
        serializer = Serializer()
        raw_message = serializer.serialize(transaction.request)

        return raw_message
