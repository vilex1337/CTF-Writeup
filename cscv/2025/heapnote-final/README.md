# heapnote-final

**CSCV Finals, 2025** · pwn · integer overflow, out-of-bounds heap access, FILE overwrite, ret2libc

Protections: Full RELRO, canary, NX, PIE (glibc 2.39)

## Challenge
Notes of 32 bytes in one heap buffer of 0x1e0 bytes. The user can write a note, read a note, or save a note to
`/tmp/message.txt`. `main` opens this file right after it allocates the buffer, so the `FILE` object is
directly behind it.

## Bug
1. `read_note` prints "Invalid index", but then reads the note anyway.
2. `write_note` allows index 15, but the buffer only has space for the notes 0 to 14.
3. The size check uses a signed absolute value. `-2147483648` stays negative and passes:

```c
if (n <= 0)
    n = -n;
if (n <= 32)
    return n;        // used as an unsigned length
```

## Exploit
A message is first read into a 32-byte stack buffer. The index is directly behind it, in front of the canary.
A longer message changes the index after the check, and the 32 bytes are then copied to that index.

1. Read notes 0x12 and 0x13. They are inside the `FILE` object, and contain a libc address (`_chain`) and a
   heap address (`_lock`).
2. Overwrite the `FILE` object. Note 15 sets `_IO_CURRENTLY_PUTTING` in `_flags`, so that glibc trusts the
   write pointers. Notes 0x10, 0x11 and 0x13 set the file descriptor to 1 and the pending output to the memory
   around the stack canary, which is in the thread control block at libc - 0x2898.
3. Save a note: glibc first writes the pending output, with the canary, to stdout.
4. Overflow the stack buffer again, now with the correct canary and a chain: `pop rdi; ret`, `/bin/sh`, `ret`,
   `system`.

## Run it
Step 2 needs the thread control block right below libc. On a normal disk this is no longer true since Linux 5.18, so
start the exploit from the root of the repo with `./run_local.sh cscv/2025/heapnote-final`.

It pauses once, press Enter. 89 of 100 local runs worked. The others had a newline in the canary or an address, and
a message ends there.
