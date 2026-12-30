from pwn import *
import sys
from datetime import datetime
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./secret"
exe = context.binary = ELF(_path, checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

chall = conn()

def _sendline(_rgx, _data):
    chall.sendlineafter(_rgx, _data)

def check():
    chall.interactive()
    exit()

arr = [0xD, 0x3, 0x41, 0x19, 0x3A, 0x25, 0x0F, 0x79, 0x22, 0x28]

def res():
    v12 = datetime.now().second + 1
    print(v12)
    # a reversed number always ends in 1, so only odd numbers are possible
    for num in range(1, 2000, 2):
        acc = 0
        for i in range(10):
            v11 = i + v12
            acc ^= (num % v11) ^ arr[i]
        if(acc == 0):
            return num
    return 0

def main():
    # in seconds 0 to 22 no number passes the check
    while datetime.now().second < 23:
        sleep(1)
    _ans = res()
    print(bin(_ans))
    _ans = int(bin(_ans)[2:][::-1], 2)
    print(bin(_ans))
    _sendline(b'the jar?', str(_ans).encode())
    check()

if __name__ == "__main__":
    main()
