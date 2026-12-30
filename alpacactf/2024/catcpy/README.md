# catcpy

**AlpacaHack Round 6 (Pwn), 2024** · pwn · stack overflow, ret2win

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
A menu with two commands on a 0x100-byte stack buffer: `strcpy` copies a line into it, `strcat` appends
one. `win()` prints the flag, but nothing calls it.

## Bug
Each line can be up to 0xff bytes, and `strcat` never checks how full the buffer already is:

```c
char buf[0x100];
...
case 2:
  get_data();            // fgets into g_buf, up to 0xff bytes
  strcat(buf, g_buf);    // appended after whatever is already in buf
```

There is no canary, so the return address can be overwritten directly.

## Exploit
1. `strcpy` 0x90 bytes, so the next `strcat` starts at a known offset.
2. `strcat` padding plus the address of `win`. The return address is 0x118 bytes after the start of `buf`.
3. `strcat` stops at the first zero byte, so one call cannot write the zero bytes at the top of the
   address. Repeating steps 1 and 2 five times, one byte lower each time, fixes this: the terminator of
   each copy clears one more byte, and the last copy lands exactly on the return address.
4. Pick an unknown menu option. `main` returns into `win`.

## Run it
`python3 solve.py local` runs the exploit against the local binary.
