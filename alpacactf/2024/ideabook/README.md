# ideabook

**AlpacaHack Round 6 (Pwn), 2024** · pwn · heap, out-of-bounds index, heap overflow

Protections: Full RELRO, canary, NX, PIE (glibc 2.35)

**Status: unfinished.** The script leaks a heap address and puts a libc pointer on the heap, but gets no shell.

## Challenge
A note manager with create, edit, read and delete. It has room for 8 notes of up to 0x100 bytes, with the
pointers in `note_list` and the sizes in `size_list`. The flag file has an unpredictable name, so the goal is
a shell.

## Bug
The index is compared with the size of the array in bytes, not with the number of entries:

```c
unsigned short size_list[MAX_NOTE];    // MAX_NOTE is 8, so this is 16 bytes
unsigned char *note_list[MAX_NOTE];
...
if (idx > sizeof(size_list)) {         // accepts 0 to 16
```

`note_list` starts 0x20 bytes after `size_list`, so `size_list[16]` is the same memory as the first two bytes
of `note_list[0]`. The size of note 16 is therefore the low 16 bits of the pointer of note 0.

## What the script does
1. Creates note 16 with size 0, and later note 0. The pointer of note 0 becomes the size of note 16 (0x?4c0,
   the first digit depends on ASLR), so note 16 can be read and edited far past its 0x20-byte chunk.
2. Reads note 16. The next chunk is note 1, which was freed into the tcache. glibc 2.35 stores the tcache
   next pointer as `(address >> 12) ^ next`, and next is zero here, so this leaks the heap page address.
3. Edits note 16 to change the chunk size of note 2 to 0x441. The fake chunk ends where the data of note 5
   starts, and note 5 is filled with 0x21 values so that the checks in `free` pass.
4. Deletes note 2. The chunk is too big for the tcache, so it goes to the unsorted bin and now contains
   pointers into libc.

The script stops here. Still missing: reading the libc pointer back through note 16, and turning the overflow
into code execution.

## Run it
`python3 solve.py local` runs these steps and then leaves you at the menu of the program.
