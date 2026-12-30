# lostmemory

**NahamCon CTF, 2025** · pwn · use after free, tcache poisoning, GOT overwrite, format string

Protections: Partial RELRO, no canary, NX, no PIE (glibc 2.31)

## Challenge
A heap menu with ten slots: allocate up to 0x100 bytes, write, select a slot, free, store a stack address, exit.
The pointers (`ptr`), the selected index (`memIndex`) and the sizes (`ptrSize`) are globals, in this order.

## Bug
Free keeps the pointer and the size, and write uses both without a check, so it can change a freed chunk:

```c
free(ptr[memIndex]);                                // choice 4: ptr[memIndex] is not cleared
...
memcpy(ptr[memIndex], input, ptrSize[memIndex]);    // choice 2
```

## Exploit
1. Allocate 0x100 bytes in slots 0 and 1, free slot 1, then slot 0. Write `&ptr[1]` (0x4041c8) into the freed
   chunk of slot 0. This is its tcache `next` pointer, which glibc 2.31 does not mangle.
2. Allocate twice in slot 0. The second time, `malloc` returns `&ptr[1]`. Now a write through slot 0 sets the
   address of slot 1, and slot 1 writes to it. The write through slot 0 copies 0x100 bytes, so it also contains
   valid values for `memIndex` and `ptrSize`.
3. Point slot 1 to `free@GOT` and write 0x401060, the lazy binding stub of `printf`. Now `free(x)` is `printf(x)`.
4. Write `|%10$p|%13$p|` into a new chunk and free it. This prints the saved `rbp` of `vuln`, which is the frame
   address of `main`, and the return address of `main`, which is in libc.
5. Point slot 1 to the return address of `main` (frame address + 8), write a one_gadget (libc + 0xe3b01) and exit.

## Run it
`python3 solve.py` runs the exploit against the local binary. 196 of 200 local runs worked. The others had a
newline byte in an address, and `fgets` stops there.
