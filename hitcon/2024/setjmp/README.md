# setjmp

**HITCON CTF Quals, 2024** · pwn · use after free, tcache double free, `__free_hook`

Protections: Full RELRO, canary, NX, PIE (glibc 2.31)

## Challenge
A user manager: create a user, delete one, change a password, list all users, restart. Each user is a heap
chunk with name, password, `prev` and `next` in a circular linked list, and `main` keeps a pointer to the
newest one. The menu uses `setjmp` and `longjmp` instead of a loop. `restart` jumps back to the start of `main`
and begins a new list with one user, `root`.

## Bug
Deleting a user frees the chunk, but `main` keeps its pointer even if it was the newest user (decompiled, names
added):

```c
user->prev->next = user->next;
user->next->prev = user->prev;
free(user);                      // main's pointer to the list is not updated
```

If it was the only user, its `next` still points to itself, so listing users and changing the password keep
working on the freed chunk.

## Exploit
1. Heap leak: delete `root`, change its password and delete it again. The password field overlaps the tcache
   key, so this gets past the double free check. The chunk now links to itself, and the list shows its address
   as the name.
2. Arbitrary write: after a third free, the chunk is in the tcache three times. Two new users get it back and
   set its next pointer through their name. The third new user is placed at that address, so its name and
   password write 16 bytes there.
3. Libc leak: use the write to change the chunk's size to 0x441. Create 15 more users so that this fake chunk
   ends at a real chunk, then free it. It is too big for the tcache, so it goes to the unsorted bin.
4. After four restarts, the last 0x30 bytes of that chunk hold a pointer into `main_arena`. Its lowest byte is
   zero, so it would print as an empty string. A user with the name `\n` at this address replaces only that
   byte, and the list prints the rest.
5. Shell: restart, then use the write to set `__free_hook` to `system`. Create a user named `/bin/sh` and
   delete it, so that `free(user)` runs `system("/bin/sh")`.

## Run it
`cd home && python3 solve.py LOCAL`, then press Enter when the script pauses.

Vietnamese version: [home/writeup/writeup.md](home/writeup/writeup.md)
