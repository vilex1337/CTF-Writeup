# foundmemory

**NahamCon CTF, 2025** · pwn · use after free, tcache poisoning, tcache struct overwrite, `__free_hook`

Protections: Full RELRO, canary, NX, PIE (glibc 2.31)

## Challenge
A heap menu with 100 slots: allocate a chunk (always 0x30 bytes), free it, view it (prints 0x30 bytes) and edit it
(reads up to 0x2f bytes). Each slot stores a pointer and a size.

## Bug
`free_chunk` resets only the size. `view_chunk` and `edit_chunk` check only the pointer, so they still accept a
freed chunk:

```c
free(slot->ptr);
slot->size = 0;             // free_chunk: ptr is not cleared
```

## Exploit
1. Free a chunk and view it. Its second qword is the tcache `key`, a pointer to the tcache struct at heap base +
   0x10.
2. Free three chunks and set the `next` pointer of the last one to heap base + 0xa0. The tcache struct keeps the
   list head of the 0x40 bin there, and glibc 2.31 does not mangle `next`. Two allocations later, slot 1 edits
   this head.
3. Set the head to heap base + 0x10 and allocate: slot 2 now edits the tcache counters. With these two slots,
   `malloc` returns any address: set the counter to 1, set the head to the address, allocate.
4. Leak libc. Chunks of this size go to the tcache or to a fastbin, which contain no libc pointers. So change the
   size field of a chunk to 0x101 (it then covers four chunks) and set the counter of the 0x100 bin to 0xffff. The
   bin looks full, `free` puts the chunk into the unsorted bin, and view prints a pointer into `main_arena`.
5. Write `system` to `__free_hook`, write `/bin/sh` into a new chunk and free it.

## Run it
`python3 solve.py` runs the exploit against the local binary.
