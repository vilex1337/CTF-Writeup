# ipmanagement

**0CTF, 2024** · pwn · out-of-bounds bit write, tcache poisoning, libc GOT overwrite, stack pivot

Protections: Full RELRO, canary, NX, PIE, stripped (glibc 2.35)

## Challenge
The program keeps a set of IP addresses as a bitmap on the heap, with one bit for each address between a start
and an end address. Bits can be set or cleared for one address, a range or a CIDR block, and read one by one.

## Bug
The address is compared with the start of the set before the CIDR mask is applied, so the index can be negative:
```c
if (ip < start || ip > end) _exit(-1);
ip &= ~mask;                             // can now be lower than start
for (i = ip; i <= (ip | mask); i++)      // only this upper end is checked again
  set[(int)(i - start) / 8] |= 1 << ((i - start) & 7);
```
This changes bits in front of the chunk, such as its size field. New sets are also never cleared, so reading one
shows old heap data.

## Exploit
1. Clear bit 8 in the size of a 0x580 chunk to make it 0x480, put a fake size field at its new end, and free it
   into the unsorted bin. A new set in the same place still holds a libc pointer.
2. Free a set and create it again. Its first 8 bytes are the encoded tcache `next` field: the heap address >> 12.
3. Change the size of a 0x30 chunk to 0x130 and free it. The next set of that size overlaps the chunks behind it.
   Use it to point a free chunk's `next` into the tcache struct, which stores the list heads of all bins.
4. With new list heads, place sets on `environ` (stack leak), on the stack and on libc's GOT entry of `mempcpy`.
5. Write `pop r13; ret`, 0 and a one-gadget to the stack, and `add rsp, 0x418; ret` to the GOT entry.
6. Delete the set on the GOT. `free` rejects it, and the code that prints the error calls `mempcpy`. The gadget
   there moves `rsp` to the chain, and the one-gadget starts `/bin/sh`.

## Run it
`python3 solve.py` runs the exploit against the local binary. It reads 40 bits of the libc address and assumes
that the byte above them is 0x7f. 294 of 300 local runs worked; in the other 6 that byte was 0x7e.
