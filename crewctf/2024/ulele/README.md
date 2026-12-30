# ulele

**CrewCTF, 2024** · pwn · integer truncation, use after free, tcache poisoning, ROP

Protections: Full RELRO, canary, NX, PIE, stripped (glibc 2.37)

## Challenge
A C++ program to add, view and destroy notes. A vector holds pointers to small note objects, and each object
points to a data buffer of 0x64 bytes.

## Bug
`destroy` uses the index once as an 8-bit and once as a 32-bit number:
```c
free_note(notes, (unsigned char)idx);     // frees the data of note idx & 0xff
notes[idx] = 0;                           // clears entry idx; there is no upper limit
```
With index 0x104, note 4 is freed but stays in the vector, and 8 zero bytes are written outside the vector.

## Exploit
1. Add 32 notes, destroy 0x104 and 0x105, then view notes 4 and 5. Their encoded tcache `next` fields give the
   heap addresses.
2. Index 0x117 writes its zero to the tcache key of note 4, so `free` cannot detect a double free. Destroy 0x117,
   add a note (it gets the memory of note 0x17 back) and destroy 0x104, four times in total.
3. Add three notes. The first one writes a target address into the `next` pointer of note 4, the second takes
   note 4 out of the list, and the third is stored at the target.
4. Target 1 is the object of note 0. The size field of its data chunk comes right after it and is set to 0x441.
   When note 0 is destroyed, this chunk goes to the unsorted bin, and viewing note 0 shows a libc pointer.
5. Target 2 is the same object. Point it to `environ` and view note 0 to get a stack address.
6. Target 3 is the saved `rbp` and return address of the add function itself, 0x188 bytes below that address. The
   note is a ROP chain that calls `system("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary. The leaks are read as text lines, so a run fails
if a leaked address contains a zero byte or a newline: 186 of 200 local runs worked.
