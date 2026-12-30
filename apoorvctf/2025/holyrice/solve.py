from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./rice-cooker"
exe = context.binary = ELF(_path, checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

chall = conn()

def main():
    text = '6!!sbn*ass%84z@84c(8o_^4#_#8b0)5m_&j}y$vvw!h'
    src = '0123456789abcdefghijklmnopqrstuvwxyz_{}'
    text = text[::-1]
    flag = ''
    i = 0
    while i < len(text):
        c = text[i]
        flag += src[(src.index(c) - 7) % 0x27] if c in src else c
        # skip the symbol that was inserted after the characters 0, 3, 6, ...
        i += 2 if (len(flag) - 1) % 3 == 0 else 1
    print(flag)
    chall.sendline(flag.encode())
    print(chall.recvall(timeout=2).decode())

if __name__ == "__main__":
    main()
