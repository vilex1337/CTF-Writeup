from pwn import *
from ctypes import CDLL
import sys

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote


def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process("./chall")


chall = conn()

# same generator and same seed as the target: srand(time(0))
libc = CDLL("libc.so.6")
_seed = libc.time(0)
libc.srand(_seed)

flag = chall.recvuntil(b'\n')[:-2].decode().split()
_flag = b''
for i in range(len(flag)):
    _flag += bytes([int(flag[i], 10) ^ (libc.rand() & 0xff)])

print(_flag)
