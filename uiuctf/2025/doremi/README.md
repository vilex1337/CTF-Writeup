# doremi

**UIUCTF, 2025** · pwn · double free, mimalloc metadata, FILE struct overwrite

Protections: Full RELRO, canary, NX, PIE (musl 1.2.5 with mimalloc 2.2.4)

## Challenge
A note manager with 16 slots: create, delete, read and update a 128-byte note. The binary uses musl, but
`malloc` and `free` come from Microsoft's mimalloc.

## Bug
`delete` keeps the pointer, so a freed note can still be read, changed and freed again:

```c
void delete() {
   unsigned int number = get_index();
   free(notes[number]);          // notes[number] is not cleared
```

## Exploit
1. Read a new note. Its first 8 bytes still hold the free-list pointer to the next block, which is segment +
   0x10100. A segment is the large region that mimalloc takes its blocks from.
2. Allocate 32 notes to use up the first free list. Then free note 0, note 1 and note 0 again. mimalloc does
   not detect this, and its list of free blocks becomes a loop.
3. The next create returns the block of note 0, which is still in the list. Write segment + 0x190 into it.
   After two more creates, the next one returns this address. It is the `free` field of the page metadata, the
   pointer to the next block to hand out. From now on, a write to note 0 chooses the address that the next
   create returns.
4. Choose segment + 0x110. At +0x118 mimalloc stores the thread id, which is the TLS address. For the main
   thread musl keeps the TLS inside its own image, so reading this note gives the libc base.
5. Choose musl's `stdout` FILE struct. Put "/bin/sh" at its start and `system` in its `write` pointer (+0x48).
6. The menu prompt, `printf("YAHNC> ")`, calls `stdout->write(stdout, ...)`, which is now `system("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary. Press Enter at the pause.
