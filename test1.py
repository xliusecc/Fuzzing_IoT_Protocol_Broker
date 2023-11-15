import binascii
pro = b'\x11\x9f\x9a\x06L!3Y"\x8b\x1d&\x00\t8fNJH7I62\x00\x07HJwUxuL\'\xaa\xd2Z\xc1'
prob_value = pro.decode(errors='ignore')
print(len(pro))
print(prob_value)
