#!/usr/bin/env python3
"""PBKDF2 key derivation function."""
import sys,hashlib,struct

def hmac_sha256(key,msg):
    bs=64
    if len(key)>bs:key=hashlib.sha256(key).digest()
    key=key.ljust(bs,b'\x00')
    return hashlib.sha256(bytes(k^0x5c for k in key)+hashlib.sha256(bytes(k^0x36 for k in key)+msg).digest()).digest()

def pbkdf2(password,salt,iterations=100000,dk_len=32):
    if isinstance(password,str):password=password.encode()
    if isinstance(salt,str):salt=salt.encode()
    blocks=[];block_num=1
    while len(b''.join(blocks))<dk_len:
        U=hmac_sha256(password,salt+struct.pack('>I',block_num))
        result=U
        for _ in range(iterations-1):
            U=hmac_sha256(password,U)
            result=bytes(a^b for a,b in zip(result,U))
        blocks.append(result);block_num+=1
    return b''.join(blocks)[:dk_len]

def main():
    if len(sys.argv)>1 and sys.argv[1]=="--test":
        dk=pbkdf2("password","salt",iterations=1000,dk_len=32)
        assert len(dk)==32
        # Same input = same output
        dk2=pbkdf2("password","salt",iterations=1000,dk_len=32)
        assert dk==dk2
        # Different password = different key
        dk3=pbkdf2("other","salt",iterations=1000,dk_len=32)
        assert dk3!=dk
        # Different salt = different key
        dk4=pbkdf2("password","pepper",iterations=1000,dk_len=32)
        assert dk4!=dk
        print("All tests passed!")
    else:
        dk=pbkdf2("mypassword","randomsalt",iterations=10000)
        print(f"Derived key: {dk.hex()}")
if __name__=="__main__":main()
