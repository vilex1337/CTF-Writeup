# goodtrip

**AKASEC CTF, 2024** · pwn · shellcode, byte filter bypass, GOT

Protections: Full RELRO, no canary, NX, no PIE

## Challenge
The program asks for a code size and reads up to 0x999 bytes of shellcode into a page at the fixed address
0x1337131000. It then removes the write permission with `mprotect`, checks the code with a filter, clears
`rsp`, `rbp` and other registers, and jumps to the page. The goal is a shell.

## Bug
The filter rejects the shellcode if it contains one of these byte pairs: `0f 05` (`syscall`), `0f 34`
(`sysenter`) or `cd 80` (`int 0x80`):

```c
if (!memcmp(bad[i], code + pos, 2))
    return 1;                           // "nop, not happening."
```

It only looks at the bytes of the shellcode itself, which can still jump to a `syscall` instruction that is
already in libc. The libc address is easy to get: without PIE the GOT is at a fixed address, and with Full
RELRO it is filled in before `main` starts.

## Exploit
1. Send 0x1000 as the code size, so that `mprotect` covers the whole page.
2. In the shellcode, load the address of `read` from its GOT entry at 0x403fc0.
3. Add 15. This is the distance from the start of `read` to its `syscall` instruction in the libc of the
   server. It is the same in glibc 2.38 and 2.39.
4. Set `rax` = 0x3b, clear `rsi` and `rdx`, and point `rdi` to `/bin/sh`, which is stored in the page after
   the code. Then jump to the `syscall` instruction. This runs `execve("/bin/sh", 0, 0)`, which does not need
   a stack.

Flag: `AKASEC{y34h_You_C4N7_PRO73C7_5om37hIn9_YoU_doN7_h4V3}`

## Run it
`python3 solve.py` gives a shell with the local binary, `python3 solve.py <host> <port>` attacks a remote one.
In the local run the script looks up the distance from step 3 in the system libc.
