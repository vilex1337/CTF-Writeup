# warden

**VSL CTF, 2026** · pwn · format string leak, stack overflow, ret2win

Protections: Full RELRO, canary, NX, PIE, 32-bit x86

## Challenge
The function `tft` reads a line, prints it and reads a second line. `win` prints `flag.txt`, but nothing calls
it, and it first checks three global variables and its argument.

## Bug
```c
char s[32];
gets(s);
printf(s);                       // the input is the format string
puts("Pow Pow Pow");
gets(s);                         // no length limit
```

## Exploit
1. First line: `%18$p|%3$p|%15$p|`. This leaks the saved `ebp` (a stack address), a code address in `tft` (PIE
   base + 0x1433) and the canary.
2. Second line: 32 bytes for `s`, the canary, 4 bytes of padding, saved `ebx`, saved `ebp` and the return
   address.
3. Return to `win + 0x64` (PIE base + 0x1388), the first instruction after the four checks.
4. This skips the start of `win`, which normally sets `ebx` and `ebp`, so the overflow must provide them.
   `ebx` is the GOT address (PIE base + 0x3fb0), which the code uses for strings and library calls. `ebp` is a
   stack address 0x100 above the leaked one, because `win` keeps its local variables below it.
5. `win` prints the flag. After that its own canary check fails, and the program aborts.

## Run it
`python3 solve.py` runs the exploit against the local binary, which needs a 32-bit libc. 294 of 300 local runs
worked. It fails when the canary or an address contains a newline byte, because `gets` stops there.
