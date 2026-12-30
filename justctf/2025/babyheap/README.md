# babyheap

**justCTF, 2025** · pwn · use after free, tcache poisoning, top chunk overwrite, exit handlers

Protections: Full RELRO, canary, NX, PIE (glibc 2.39)

## Challenge
A menu to create, read, update and delete chunks in 20 slots. Every chunk has 0x30 bytes, which is too small
for the unsorted bin, the usual source of a libc address.

## Bug
"Delete" keeps the pointer, so "read" and "update" still work on a freed chunk:

```c
if (chunks[index])
  free(chunks[index]);       // chunks[index] is not cleared
```

## Exploit
1. Read the first freed chunk. Its tcache `next` pointer is 0 XORed with its own address >> 12, so this value
   is the heap base >> 12.
2. Change the `next` pointer of a freed chunk to heap base + 0x310, the header of the top chunk. The second
   `malloc` returns it. Change the top size from 0x20cf1 to 0xcf1, which still ends on a page boundary.
3. Send 0xd00 digits to the menu. `scanf` keeps them in a heap buffer that grows to 0x1000 bytes. The top
   chunk is now too small, so `malloc` extends the heap, and the old top area ends up in the unsorted bin. The
   slot from step 2 still points there, so "read" prints a pointer into `main_arena`.
4. Poison the tcache twice more. Set the pointer guard (libc - 0x2890) to 0, then write an exit handler into
   `initial` (libc + 0x204fc0): `system`, rotated left by 0x11, with `/bin/sh` as its argument.
5. Send a letter to the menu. `scanf` fails and the program calls `exit(0)`, which runs the handler.

## Run it
Step 4 needs thread-local storage right below libc. On a normal disk this is no longer true since Linux 5.18,
so start the exploit from the root of the repo with `./run_local.sh justctf/2025/babyheap`.

The script pauses three times, press Enter each time.
