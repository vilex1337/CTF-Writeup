# dragonball

**HCMUS-CTF, 2025** · pwn · use after free, double free, tcache_perthread_struct overwrite

Protections: Full RELRO, canary, NX, PIE (glibc 2.39)

## Challenge
A Dragon Ball menu game. The player earns gold in fights, can buy another class (a table of functions such as
`show_info(player)`) and can broadcast messages, which are kept in a linked list.

## Bug
A class change runs the destructor of the old class, which frees `player->special`, before it checks the gold:

```c
player->class->destruct(player);          // free(player->special)
if (player->gold < new_class->cost)
  return printf("Not enough gold ...");   // player->special still points to the freed chunk
```

## Exploit
1. Spend the gold and fail a class change as a Saiyan. The next message node lands in the freed `special`, a
   0x40 chunk. Both have a pointer at offset 0x20: the text of the node, and a string that the Saiyan
   destructor frees. From now on, each failed change frees this chunk and the pointer at its offset 0x20.
2. Delete enough messages to fill the tcache. The chunk goes to the fastbin, and a second failed change puts it
   there again. A new message takes it as its node, a third failed change frees it, and "View Broadcasts"
   prints its `next` pointer. glibc XORs it with the address of the chunk >> 12, but both chunks are in the
   same page, so it decodes from the top 12 bits down. This gives the heap address.
3. A later message gets the chunk as its text. Fill it with heap + 0x10, the `tcache_perthread_struct`. The next
   failed change frees this structure, and a 0x280-byte message gets it back and writes fake tcache lists.
4. Two of them lead to the text pointer of a listed message. Change it and view the messages to read the class
   pointer of the player (binary + 0x7160), then `stdout` in the binary (libc + 0x2045c0).
5. A third leads to the player: write `/bin/sh` and a fake class (`show_info` = `system`), then view the player.

## Run it
`python3 solve.py` gives a shell with the local `chall_patched`.

86 of 100 local runs worked. The others had a zero byte in a leaked address, where the program stops printing. On a
normal disk this happens in 1 of 8 runs: libc is aligned to 2 MB there, so the third byte of the address has only
eight possible values, and one of them is 0.
