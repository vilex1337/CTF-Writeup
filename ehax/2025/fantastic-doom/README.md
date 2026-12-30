# fantastic-doom

**EHAX CTF, 2025** · pwn · stack overflow, libc leak, ret2libc

Protections: Partial RELRO, no canary, NX, no PIE (glibc 2.27)

## Challenge
The program prints a long line that looks like random hex, asks for an authcode and always answers
`Failed Login`.

## Bug
`gets` reads the authcode into a 0x80-byte buffer at `rbp-0xa0`, so it can overwrite the return address. The hex
line also hides a libc address. It is made of 69 blocks, and block 43 is followed by a pointer:

```c
for (i = 0; i <= 0x44; i++) {
  printf("0x44");
  ...                                       // "4F" a random number of times, then "4D"
  if (i == 42) printf("%p", &wctrans);      // wctrans is a libc function
}
```

## Exploit
1. Every block starts with `0x`, and so does the pointer. The first 43 blocks come before it, so the 44th `0x`
   in the output is the start of the pointer. `wctrans` is at offset 0x1255e0 in this libc, which gives the libc
   base.
2. Send 0xa8 bytes of padding and this chain: `pop rdi; ret` (0x400973), the address of `/bin/sh` in libc,
   `ret`, `system`. The extra `ret` aligns the stack to 16 bytes. Without it, a `movaps` in `do_system` crashes
   before the shell starts.
3. `main` prints `Failed Login` and returns into the chain.

## Run it
`python3 solve.py` runs the exploit against the local binary.
