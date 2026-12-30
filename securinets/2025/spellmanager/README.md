# spellmanager

**Securinets CTF Quals, 2025** · pwn · use after free, fastbin poisoning, tcache poisoning, environ leak

Protections: Full RELRO, no canary, NX, PIE (glibc 2.39)

## Challenge
A menu to add, edit, view and delete up to 32 spells. Each spell is a chunk from `calloc(1, 0x6c)`. The
feedback option works twice: it reads up to 0x100 bytes into a chunk from `malloc` and prints them.

## Bug
`delete_spell` keeps the pointer, so edit, view and delete still work on the freed chunk:

```c
if (idx >= 32 || !grimoire[idx])
    return puts("Invalid slot.");
free(grimoire[idx]);              // grimoire[idx] is not cleared
```

## Exploit
In this glibc, `calloc` does not take chunks from the tcache. New spells reuse fastbin chunks, and only
feedback takes chunks from the tcache.

1. Add 13 spells and free slots 0 to 6 to fill the tcache. Slot 0 was freed first, so its `next` is NULL,
   which safe-linking stores as `address >> 12`. Viewing slot 0 prints it. This gives the start of the heap
   and the key for all other pointers on the same page.
2. Free slots 8 and 9 into the fastbin. Edit slot 9 so that `fd` points to data in spell 0 that looks like a
   chunk with the size field 0x81. Of the next two spells, the second one overlaps the header of spell 1.
3. Set the size field of spell 1 to 0x481 and free slot 1 again. This is too big for the tcache, so the chunk
   goes to the unsorted bin and viewing slot 1 prints a libc address.
4. Edit slot 6, the first tcache entry, to point 0x78 bytes in front of `environ`. The second feedback is
   allocated there. It has no zero byte at its end, so `puts` also prints `environ`, a stack address.
5. `main` has a local variable with the value 0x81 at `rbp-8`. It works as the size field of a fake chunk
   whose data starts at the saved rbp. Free slots 11 and 12 to refill the tcache, and repeat step 2 with this
   chunk.
6. The new spell overwrites the saved rbp with a writable libc address, and the return address with
   `pop rax; ret`, 0 and a one-gadget, which needs both. Leave the menu, and `main` returns into it.

## Run it
`python3 solve.py` runs the exploit against the local binary. It pauses twice, press Enter each time.

82 of 100 local runs worked. The leaks are read as strings, so a run fails if an address contains a zero or
whitespace byte. For the libc address, this alone happens in 1 of 8 runs on a normal disk: libc is aligned to 2 MB
there, so the third byte of the address has only eight possible values, and one of them is 0.
