# pacipac

**CrewCTF, 2024** · pwn · negative array index, arbitrary free, tcache poisoning, pointer authentication

Protections: Full RELRO, canary, NX, PIE (glibc 2.35)

## Challenge
A book shop with pointer authentication in software. `sign(p)` stores a 16-bit tag in the top bits of a pointer.
The tag is a polynomial of `p` with 10 random coefficients. The program signs the book pointers and the return
address of `main`, and checks the tag before `free` and before `main` returns.

## Bug
The index is a signed int. Reading a price has no check, and setting one only has an upper limit:
```c
unsigned long price[10];                     // rbp-0xb0
printf("... %lu\n", idx, price[idx]);        // option 1
if (idx > 10) puts("OOB Access!");           // option 2
else scanf("%lu", &price[idx]);
```

## Exploit
1. Read old stack values at index -10 (PIE), -6 (stack) and -16 (libc). After one normal delete, index -2 is the
   local variable `ptr` and gives the heap address.
2. Free any address without a tag: write it to `ptr` (index -2), then set index -5. That is the return address of
   the `scanf` call that does the write, so `scanf` returns to the `free(ptr)` call behind the tag check.
3. Fill the books with 0x111 as fake chunk sizes. Free a book and a fake chunk that overlaps it. A new book in
   the fake chunk overwrites the tcache key of the first one, which can then be freed again. This double free
   gives a chunk at any address.
4. Overwrite the coefficients with 0, and their count too (one of the two would be enough). Every tag is now 0,
   so a normal address passes the check.
5. Write a ROP chain for `system("/bin/sh")` over the return address of `main` and exit.

## Run it
`python3 solve.py` runs the exploit against the local binary.
