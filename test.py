import random
import binascii
from subprocess import Popen, PIPE, STDOUT
# import pyradamsa
from libs.state_var import *
from pprint import pprint
import socket
import signal
import select
import eventlet
eventlet.monkey_patch()  # 必须加这条代码
from time import *
import scapy.all as scapy
# print(random.getrandbits(1))


# nn=binascii.unhexlify('2003008c00').decode()
# print(nn)

# print(random.getrandbits(2))

# print(~0)
# print(~1)

# def radamsa_fuzz(original_str):

#     p = Popen(['radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)

#     try:
#         fuzzed_str = p.communicate(input=original_str.encode())[0].decode()
#     except UnicodeDecodeError:
#         fuzzed_str = original_str

#     return fuzzed_str
def radamsa_fuzz(original_str):

    p = Popen(['radamsa'], stdout=PIPE, stdin=PIPE, stderr=STDOUT)

    fuzzed_str = p.communicate(input=original_str.encode())[0]
    print(fuzzed_str)
    fuzzed_str = fuzzed_str.decode()
    return fuzzed_str

def pyradamsa_fuzz(ori):
    fuzzer = pyradamsa.Radamsa()
    fuzzed = fuzzer.fuzz(ori.encode())
    print(fuzzed)
    return fuzzed.decode(errors='replace')
# print(pyradamsa_fuzz('aaa'))

# print(bytearray.fromhex('3118000474657374007b2268656c6c6f223a22776f726c64227d302c001874657374746f7069632f74657374343239343936373239327b2268656c6c6f223a221f4a9776f726c64227d3023000f74657374746f7069632f7465737434007b2268656c6c6f223a22776f726c64227d301e000f74657374746f7069632f74657374307b7d7b7d7c7b7d7b7c7b7d7b7c3118000574657374317b2268656c6c6f223a22776f726c64227d'))

# p = './data/input.pcapng'
# packets = scapy.rdpcap(p)

# for i in packets:
#     p.show()

# global x
# x = 6
# def t(x):
#     x = 5

# t(x)
# print(x)

# print(list(range(10)))

# print(type(tuple([1])))
# def toBinaryData(identifier, byteLength, omitLength=False, maxBits=8, minValue=0):
#
#     if identifier is None:
#         fullData = ["%.4x" % byteLength,
#                     ["%.2x" % max(minValue, random.getrandbits(maxBits)) for i in range(byteLength)]]
#         if omitLength:
#             return fullData[1]
#         else:
#             return fullData
#     else:
#         fullData = ["%.2x" % identifier, "%.4x" % byteLength,
#                     ["%.2x" % max(minValue, random.getrandbits(maxBits)) for i in range(byteLength)]]
#         if omitLength:
#             return [fullData[0], fullData[2]]
#         else:
#             return fullData
#
# # print(toBinaryData(0x02, 4, True))
# # print(random.getrandbits(8))
#
# l = [1, 2]
# for i in l:
#     if i == 1:
#         l.insert(l.index(1), 3)



try:
    # Dontla 20200421 超时将抛出异常
    with eventlet.Timeout(1, True):  # 设置超时时间为5秒
        sleep(4)
    print('程序运行未超时！')
except eventlet.timeout.Timeout:
    # except:   # （或，两种都行，注意不嫩用except Exception，因为Exception是异常基类，我们这个超时异常未包含在它里面）
    print('程序运行超时！')

