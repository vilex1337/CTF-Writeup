# leaky_pipes

**OSCTF, 2024** · pwn · format string, stack leak

Protections: No RELRO, no canary, NX, no PIE, 32-bit x86

## Challenge
The program reads `flag.txt` into a stack buffer, asks for a "secret" of up to 127 characters and prints it back.

## Bug
The input is used as the format string of `printf`:

```c
char format[128];           // ebp - 0xc8
char s[68];                 // ebp - 0x48
readflag(s, 64);            // s holds the flag
scanf("%127s", format);
printf(format);
```

## Exploit
1. `format` starts at argument 4 of this `printf` call. The flag buffer is 128 bytes (32 words) after it, so the
   flag starts at argument 36.
2. Send `%44$08x%43$08x...%36$08x|`. This prints nine words (36 bytes of the stack), the last one first. `08` keeps
   the leading zeros, so every word has eight digits.
3. x86 is little-endian, so in this order the output is one long hex number that ends with the first characters of
   the flag. The script converts the number to bytes and reverses them.

## Run it
`python3 solve.py` prints the flag from `flag.txt`, followed by other stack data. A 64-bit system needs the 32-bit
libc for this binary.
