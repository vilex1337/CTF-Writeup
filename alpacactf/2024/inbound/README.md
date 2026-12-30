# inbound

**AlpacaHack Round 6 (Pwn), 2024** · pwn · negative array index, GOT overwrite

Protections: Partial RELRO, NX, no PIE. A canary is set but never checked, because `main` ends in `exit(0)`.

## Challenge
The program asks for an index and a value, stores the value in `int slot[10]`, prints the array and calls
`exit(0)`. `win()` prints the flag, but nothing calls it.

## Bug
`index` is signed, and only the upper bound is checked:

```c
int index, value;
...
if (index >= 10) {
  puts("[-] out-of-bounds");
  exit(1);
}
...
slot[index] = value;
```

A negative index writes 4 bytes in front of `slot`. With Partial RELRO the GOT is writable, and it lies just
before `slot` in memory.

## Exploit
1. The GOT entry of `exit` is at 0x404028 and `slot` is at 0x404060, so the index is -0x38 / 4 = -14.
2. Write the address of `win` there. An `int` covers only half of the 8-byte entry, but that is enough:
   `exit` has not been called yet, so its entry still points into the PLT (0x401080) and the upper half is
   already zero. Without PIE, `win` (0x4011d6) fits in the lower half.
3. The program prints the array and calls `exit(0)`, which now jumps to `win`.

## Run it
`python3 solve.py local` runs the exploit against the local binary. `win` reads `/flag.txt`, so without that
file you will see `cat: /flag.txt: No such file or directory`.
