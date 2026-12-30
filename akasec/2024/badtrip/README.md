# badtrip

**AKASEC CTF, 2024** · pwn · shellcode, byte filter bypass, thread-local storage

Protections: Full RELRO, canary, NX, PIE (glibc 2.38)

## Challenge
This is [goodtrip](../goodtrip/README.md) with PIE. The program reads up to 0x999 bytes of shellcode into a
page at the fixed address 0x1337131000, removes the write permission, checks the code with a filter and jumps
to it. There is no GOT at a known address this time. Instead, the program prints the low 4 bytes of the
address of `puts`.

## Bug
The filter searches the page for the bytes of `syscall`, `sysenter` and `int 0x80`, but libc is full of
`syscall` instructions that the shellcode can jump to. Only the upper half of the libc address is missing.

Before the jump, `exec` clears `rsp`, `rbp` and most other registers, but not the `fs` base. `fs` points to
the thread block, which is mapped right next to libc. In a local run without ASLR:

```
7ffff7ddb000-7ffff7dde000 rw-p      thread block, fs = 0x7ffff7ddb740
7ffff7dde000-7ffff7e04000 r--p      libc.so.6
```

The two addresses are so close that their upper 4 bytes are the same, except in very rare cases.

## Exploit
1. Read the low 4 bytes of `puts` from the output.
2. In the shellcode, load `fs:0x10`, where the thread block stores its own address, and keep only the upper 4
   bytes.
3. Add the low 4 bytes of `puts` and 0x8993f. The result is the `syscall` instruction inside `read`.
4. Set `rax` = 0x3b, `rdi` = 0x1337131050 (the place of `/bin/sh` in the page) and `rsi` = `rdx` = 0, then
   jump there. This runs `execve("/bin/sh", 0, 0)`.

Flag: `AKASEC{pr3f37CH3M_Li8C_4Ddr35532}`

## Run it
`python3 solve.py` gives a shell with the local `bad_trip_patched`, `python3 solve.py <host> <port>` attacks a
remote one.
