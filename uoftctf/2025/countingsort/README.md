# countingsort

**UofTCTF, 2025** · pwn · signed char index, stack leak, one_gadget

Protections: Full RELRO, canary, NX, PIE (glibc 2.39)

## Challenge
The program reads up to 0x200 bytes, counts how often each byte value occurs and prints them in sorted order.

## Bug
The input bytes are used as array indexes, but `char` is signed:

```c
unsigned char counts[256];
unsigned char *p = counts;
for (i = 0; i < n; i++)
  p[buf[i]]++;                   // char *buf, so the index is -128 to 127
```

Bytes from 0x80 on give a negative index. The pointer `p` itself is stored 0x10 bytes below `counts`, so the
input can move `p` and then increment bytes near the new position. The canary is not touched.

## Exploit
1. First input: one byte 0xf1 (index -15) increments the second byte of `p`, which moves `p` by 0x100 to
   `rbp - 0x10`. Then 0xf6 bytes of 0x18 change the low byte of the return address from 0xbc to 0xb2, so
   `sort` returns to the instructions in `main` that call `sort` again.
2. The print loop also uses `p`, so it now shows the stack: the character `c` is printed as many times as the
   value of the byte at `p + c`. The 8 bytes at offset 0xc8 are a return address, libc + 0x2a28b.
3. Second input: 16 increments of the low byte of `p` and one of its second byte move `p` to `rbp`.
4. Add 0x20 to the saved `rbp` of `main`, which makes `[rbp-0x78]` NULL for the one_gadget. Then increment the
   low three bytes of `main`'s return address, each on its own, to reach it (libc + 0xef52b).

## Run it
`python3 solve.py` runs the exploit against the local binary. 94 of 100 local runs worked. An increment cannot
carry into the next byte, so some address layouts fail, for example when the low byte of `counts` is 0xf0.
