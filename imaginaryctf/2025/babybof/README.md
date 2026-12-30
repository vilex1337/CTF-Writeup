# babybof

**ImaginaryCTF, 2025** · pwn · stack overflow, ret2libc

Protections: Partial RELRO, canary, NX, no PIE

## Challenge
The program prints everything an exploit needs: the address of `system`, a `pop rdi; ret` gadget, a `ret`
gadget, the address of a `/bin/sh` string and the stack canary. Then it reads one line.

## Bug
The line is read with `gets`, which has no length limit:

```c
char buf[56];
...
gets(buf);
```

## Exploit
The buffer is at rbp-0x40 and the canary at rbp-8. The input is:

1. 0x38 filler bytes and the canary from the output. With the right value the check at the end of `main`
   passes.
2. 8 bytes for the saved rbp. The value does not matter here.
3. The ROP chain: `pop rdi; ret`, the address of `/bin/sh`, `ret`, `system`. The extra `ret` keeps the stack
   aligned to 16 bytes when `system` starts, as the calling convention requires.

## Run it
`python3 solve.py` runs the exploit against the local binary. 384 of 400 local runs worked. `gets` stops at a
newline, so a newline byte in the canary or in the address of `system` cuts the input short.
