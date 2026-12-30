# addition

**ImaginaryCTF, 2025** · pwn · out-of-bounds write, GOT overwrite

Protections: Partial RELRO, no canary, NX, PIE (glibc 2.35)

## Challenge
In a loop the program asks "add where?" and "add what?". It adds the second number to the 64-bit value at that
offset from the global variable `buf`.

## Bug
The offset is not checked. It can also be negative, so every writable address in the binary can be changed:

```c
fgets(s, 16, stdin);
where = atoll(s);
...
fgets(s, 16, stdin);
*(long *)(buf + where) += atoll(s);
```

## Exploit
No leak is needed: an addition changes a pointer and keeps its random base address.

1. `buf` is at offset 0x4069 in the binary and the GOT entry of `atoll` is at 0x4020, so "where" is -0x49.
   With Partial RELRO the GOT is writable.
2. `atoll` has just been called for both answers, so its entry already holds the libc address. "What" is
   0xd6f0, the distance from `atoll` (libc + 0x43670) to `system` (libc + 0x50d60).
3. Answer the next "add where?" with `/bin/sh`. The program calls `atoll(s)`, which is now
   `system("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary.
