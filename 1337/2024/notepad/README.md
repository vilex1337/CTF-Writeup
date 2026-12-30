# notepad

**1337UP LIVE CTF, 2024** · pwn · heap, use after free, tcache poisoning

Protections: Full RELRO, canary, NX, PIE · glibc 2.27

## Challenge
A note manager: create, view, edit and remove up to five notes of any size. Option 5 prints the flag, but only
if the global variable `key` is `0xCAFEBABE`, and no code sets it. At startup the program prints the address of
`main` as a gift.

## Bug
Removing a note frees it but keeps the pointer, and editing only checks that the pointer is not NULL:

```c
free(notepad[idx]);               // removeNote: notepad[idx] is not cleared
...
read(0, notepad[idx], 0x100);     // editNote: also works on a freed note
```

So a chunk can still be written after it was freed.

## Exploit
1. Subtract 0x119a from the address of `main` to get the PIE base.
2. Create notes 0 and 1 with size 0x20, then remove note 1 and note 0. Both chunks are now in the same tcache
   list, with note 0 first.
3. Edit the freed note 0. Its first 8 bytes are the `next` pointer of the tcache list. Replace it with
   base + 0x202040, an address in `.bss` 12 bytes before `key`. glibc 2.27 does not check this pointer.
4. Create two more notes of size 0x20. The first one gets the chunk of note 0, the second one gets
   base + 0x202040.
5. Write 12 bytes of padding and `0xCAFEBABE` into the second one. `key` now has the right value.
6. Choose option 5 to print the flag.

## Run it
In `challenge/`, run `python3 solve.py local`, then enter `5` in the menu.
