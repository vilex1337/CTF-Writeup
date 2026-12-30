# cash-memo

**EHAX CTF, 2025** · pwn · use after free, unsorted bin leak, tcache poisoning, `__free_hook` overwrite

Protections: Full RELRO, canary, NX, PIE (glibc 2.31)

## Challenge
A note manager with the usual menu: new, delete, edit and view. It has 100 slots, and a note can have any size.

## Bug
Delete frees the chunk but keeps the pointer, and nothing checks whether a note was deleted before:

```c
free(arr[idx]);       // arr[idx] is not cleared
--space;
```

So view and edit still work on freed chunks. Edit also accepts up to 64 bytes more than the size of the note,
but the exploit does not need that.

## Exploit
1. Create a 0x440-byte note, which is too large for the tcache, and small notes behind it, so that it cannot
   merge with the top chunk. Delete it. It goes to the unsorted bin, and view prints its `fd`, which points into
   `main_arena` (libc + 0x1ecbe0).
2. Delete notes 8, 7 and 6, which are 0x48 bytes each. Note 6 is now the head of the 0x50 tcache bin.
3. Edit note 6 and set its `fd` to `__free_hook`. glibc 2.31 has no safe-linking, so the plain address works.
4. Create two notes of 0x48 bytes. The first one gets the chunk of note 6. The second one is placed on
   `__free_hook`, and its content is the address of `system`.
5. Delete note 9, which contains `/bin/sh`. `free(ptr)` now calls `system("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary.
