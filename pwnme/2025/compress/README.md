# compress

**PwnMe CTF Quals, 2025** · pwn · off-by-one null byte, fake chunk on the stack, unsorted bin, ROP

Protections: Full RELRO, canary, NX, PIE (glibc 2.39)

## Challenge
"Flate" expands text such as `3a2b` into a 512-byte stack buffer, "deflate" does the reverse, and the menu keeps
up to four notes of 0x410 bytes. The pointer to the current note is on the stack, directly after the flate buffer.

## Bug
`flate_string` accepts up to 512 characters and then adds a terminator. For a longer text it adds none:

```c
if (total + count > 512) return;     // no terminator
...
out[pos] = 0;                        // pos can be 512, one byte after the buffer
```

## Exploit
1. `16a11111111` writes 16 characters and stops without a terminator, so `printf` goes on with old stack data and
   shows a stack pointer. In the same way, `24a11111111` shows a libc pointer.
2. Create two notes. `512a111` shows the address of note 1. Fill it with T, an address in the input buffer.
3. Select note 0 and flate 512 characters. The terminator clears the low byte of the note pointer, so edit starts
   0xb0 bytes before note 0 and reaches its header. Set `prev_size` to the distance from T, clear `PREV_INUSE`.
4. Build a fake chunk at T: this distance as its size, and the chunk of note 1 in its list pointers, which passes
   the unlink checks. Delete note 0. It is too big for the tcache, so `free` merges it with the fake chunk.
5. The unsorted bin now holds a chunk in the input buffer, which is on the stack. Set its size to 0x421, use flate
   to write a matching header after it, and create a note. This note is on the stack.
6. Clear the low byte of this pointer too. If it was 0x40, edit now starts at the saved `rbp` of `edit_note`,
   after the canary, and writes a ROP chain that sets `rbx`, `r12` and `rbp` for a one_gadget (libc + 0xef4ce).

## Run it
`python3 solve.py` runs the exploit against the local binary. Step 6 works in 1 of 16 tries, so the script
restarts the program until it works. 59 of 60 local runs gave a shell; the other one stopped at the menu.
