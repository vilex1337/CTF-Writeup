# highlands

**VSL CTF, 2026** · pwn · stack overflow, local variable overwrite

Protections: Partial RELRO, no canary, NX, no PIE, 32-bit x86

## Challenge
The program reads one line and exits. It prints `flag.txt` only if a local variable has the value 0xcafebabe,
but the code never changes it from 0.

## Bug
`gets` has no length limit, and the variable is on the stack behind the buffer:

```c
char s[32];                      // ebp-0x30
int check = 0;                   // ebp-0xc
gets(s);
if (check == 0xcafebabe) {
  // open flag.txt and print it
```

## Exploit
1. The distance from `s` to `check` is 0x24 bytes, a multiple of 4.
2. Send the 4-byte value 0xcafebabe 256 times. One of the copies lands exactly on `check`.
3. The other copies destroy the saved registers, so `main` crashes when it returns. The flag is already
   printed at that point.

## Run it
`python3 solve.py` runs the exploit against the local binary, which needs a 32-bit libc.
