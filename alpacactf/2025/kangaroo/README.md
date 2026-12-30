# kangaroo

**AlpacaHack Round 10 (Pwn), 2025** · pwn · integer overflow, function pointer overwrite, format string

Protections: Partial RELRO, no canary, NX, no PIE (glibc 2.39)

## Challenge
A global array holds 8 messages of 0x48 bytes. The menu reads a line into a slot, prints a slot, or clears the
array by calling the function pointer `fn_clear`, which is stored directly behind the array.

## Bug
`get_offset` rejects an index that is too large before it multiplies, but not a negative one:

```c
if (index >= LLONG_MAX / SIZE) exit(1);
offset = index * SIZE;                                     // SIZE is 0x48
if (offset < 0 || offset >= sizeof(g_messages)) exit(1);
```

For a large negative index the product wraps around to a small positive offset that is not the start of a slot.
A message that starts near the end of the array then runs past it.

## Exploit
1. Index -256204778801521543 times 0x48 is 0x208 modulo 2^64. A message of 0x48 bytes at offset 0x208 reaches
   `fn_clear` at offset 0x240.
2. Write 0x38 filler bytes and 0x401056 (`printf@plt+6`). Put `||%9$p` in slot 0 and choose clear, which now
   calls `printf(g_messages)`. The 9th argument is the return address of `main`, libc base + 0x2a1ca.
3. Write again, now with the address of `system`, and put `/bin/sh` in slot 0. Clear calls `system("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary. The program reads a message up to the first
newline, so a run fails if the address of `system` contains the byte 0x0a: 592 of 600 local runs worked.
