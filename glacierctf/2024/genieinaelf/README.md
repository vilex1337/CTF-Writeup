# genieinaelf

**GlacierCTF, 2024** · pwn · arbitrary byte write, /proc/self/mem

Protections: Full RELRO, canary, NX, PIE (glibc 2.39)

**Status: unfinished.** The script reads the leaked addresses and makes one test write, but gets no flag.

## Challenge
The program prints its own memory map and a stack address, then grants two "wishes". For each wish it asks for
an address and one byte, and writes the byte to that address. The goal is to read `/flag.txt` with only these
two writes.

## What is known
All addresses are given, and so is the write. The hard part is that two bytes have to be enough. This is one
wish in the decompiled `main`:

```c
s = fopen("/proc/self/mem", "wb");
fseek(s, off, 0);
fwrite(&v4, 1, 1, s);      // never flushed or closed
```

- Writes through `/proc/self/mem` ignore page permissions, so a wish can also change code and read-only data.
- The byte is not written right away. `fwrite` keeps it in the buffer of the `FILE`, and glibc flushes that
  buffer when the process exits: first the second wish, then the first one. So a wish only matters for code
  and data that `exit` still uses after the flush.

## What the script does
1. Reads the base addresses of the program and of libc from the memory map, and the stack address.
2. Uses the first wish to write the byte `s` at the stack address + 0x100. It leaves the second wish open.

## Run it
`python3 solve.py local` prints the addresses, makes the test write and lets you type the second wish.
