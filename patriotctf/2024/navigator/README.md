# navigator

**PatriotCTF, 2024** · pwn · out-of-bounds read, out-of-bounds write, ret2libc

Protections: Full RELRO, canary, NX, PIE (glibc 2.35)

## Challenge
`main` keeps a map of 320 bytes on its stack. The menu can set one byte of the map (a "pin") and view one byte.

## Bug
Both index checks are incomplete. `setPin` accepts indexes past the end of the map, and `viewPin` accepts negative
ones:

```c
if (index <= 800)               // setPin: the map has only 320 bytes
    map[index] = line[0];
...
if (index > 319)                // viewPin: index is a signed int
    index = 319;
printf("Pin:\n%c\n", map[index]);
```

## Exploit
1. View the indexes -256 to -249, one byte each. The old stack data below the map contains the address of
   `_IO_file_jumps` (libc + 0x217600), which gives the libc base.
2. Set the indexes 344 to 375. These are the return address of `main` and the 24 bytes after it. They become
   `pop rdi; ret`, the address of `/bin/sh`, a single `ret` and `system`. The `ret` aligns the stack to 16 bytes.
   Each write goes to one chosen index, so the canary at index 328 stays correct.
3. Choose 3 in the menu. `main` returns into the chain.

## Run it
`python3 solve.py` runs the exploit against the local binary and stops at the menu. Type `3` and Enter to get the
shell.
