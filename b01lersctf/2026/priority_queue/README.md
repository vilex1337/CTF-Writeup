# priority_queue

**b01lers CTF, 2026** · pwn · heap overflow, overlapping chunks, tcache poisoning

Protections: Partial RELRO, no canary, NX, PIE (glibc 2.31)

## Challenge
A priority queue of strings, stored as a min-heap ordered with `strcmp`. `peek`, `edit` and `delete` always use
the smallest string. At the start, `main` reads `flag.txt` into a heap buffer and never frees it.

## Bug
`insert` allocates only the space that the string needs, but `edit` always reads 32 bytes:
```c
char *chunk = malloc(strlen(buffer) + 1);      // insert
read(fileno(stdin), array[0], 32);             // edit
```
A short string has 24 usable bytes, so `edit` can overwrite the size field of the next chunk. It also adds no
zero byte at the end.

## Exploit
1. Insert `\x7f` (chunk A) and three more short strings (B, C, D), then delete those three. The tcache list is
   now B -> C -> D. Insert ten strings of 0x77 bytes behind them.
2. Edit A with 32 bytes. `peek` then prints on into B and shows its `next` pointer, a heap address.
3. Edit A again to change the size of B to 0x461, which ends exactly where a later chunk starts. Insert a short
   string to get B back and delete it. B goes to the unsorted bin as one big chunk that also covers C.
4. Insert a string of 0x26 bytes. It is cut from the start of the big chunk, and its last bytes overwrite the
   `next` pointer of C with the address 0x20 bytes before the flag.
5. The second of the next two inserts gets this address. Edit it with 32 bytes, so that no zero byte is left in
   front of the flag. `peek` prints both.

## Run it
`python3 solve.py` prints the flag from the local binary. `puts` stops at a zero byte and `scanf` at whitespace,
so a run can fail if the heap address contains such a byte: 191 of 200 local runs worked.
