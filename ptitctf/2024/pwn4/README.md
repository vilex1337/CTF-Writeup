# pwn4

**PTITCTF, 2024** · pwn · heap overflow, unsafe unlink, stack pivot, one_gadget

Protections: Partial RELRO, no canary, NX, no PIE, 32-bit x86 (glibc 2.31)

## Challenge
The program links three small heap objects A, B and C into a list, prints a stack address and the address of A,
reads a line into A and removes B from the list. It has a function `shell`, which this exploit does not use.

## Bug
`gets` can write past A into the pointers of B, and the program's own `unlink` does not check them:

```c
gets(A + 8);                // A, B, C = malloc(0x10); fd at offset 0, bk at offset 4
fd = B->fd;                 // unlink(B)
bk = B->bk;
fd->bk = bk;                // *(fd + 4) = bk
bk->fd = fd;                // *bk = fd
```

## Exploit
1. Both values must be writable addresses, so `unlink` cannot put a code address over a return address. Instead,
   `fd` is the address of the saved `ebp` of `unlink` minus 4, and `bk` is `A + 0x500`. When `unlink` returns,
   `main` continues with `ebp` = `A + 0x500`.
2. `main` ends with `lea esp, [ebp-8]; pop ecx; pop ebx; pop ebp; lea esp, [ecx-4]; ret`. With the changed `ebp`,
   it takes `ecx`, `ebx` and the new stack from the input on the heap.
3. The first chain returns to `main+183`, which calls `puts(ebx - 0x1da8)` and then `gets`. With the chosen `ebx`
   it prints the GOT entry of `puts`, which gives the libc base, and then reads a second line.
4. At the end of `main`, the stack moves to the second line in the same way. Its chain sets `eax` to 0 and `ebp`
   to the GOT address of libc, as the one_gadget at libc + 0x144adb requires.

## Run it
`python3 solve.py` runs the exploit against the local binary. 170 of 200 local runs worked. The others had a
newline byte in an address, and `gets` stops there.
