# gun

**LakeCTF Finals, 2026** · pwn · bit flips, pointer mangling, exit handlers, one_gadget

Protections: Full RELRO, canary, NX, PIE (glibc 2.43)

## Challenge
Two programs. `rooftop` maps the file `/tmp/libc.so.6`, flips one bit at an offset of our choice, and starts `stairwell`,
which loads this changed libc. `stairwell` prints a libc and a loader address, flips nine bits at addresses of our choice,
and calls `exit(42)`.

## Bug
The bit flips are the challenge: one in the libc file, then nine in memory. `shoot()` does not check the address:

```c
*addr = (*addr) ^ (1 << bitidx);
```

## Exploit
1. `exit` calls `_dl_fini` through a pointer stored at `initial+0x18` in libc. glibc stores it mangled, as
   `rol(ptr ^ guard, 17)`. XOR and rotation work on each bit alone, so flipping bit n+17 of the stored value flips bit n of
   the real pointer. The secret guard is not needed.
2. To change `_dl_fini` into a libc address, flip the bits of `_dl_fini ^ address`. Nine shots are enough only if at most
   nine bits are different.
3. The best target is libc+0xd8131, which runs `execve("/bin/sh", rcx, r9)`. When the handler is called, `r9` is 0, which
   is fine, but `rcx` is 1 and that is not a valid `argv`. `rbx` points to a zero in memory, an empty `argv`. The first
   shot, in `rooftop`, changes this one register in the libc file (bit 4 of the byte at 0xd80f5):

   ```
   48 89 ce    mov rsi, rcx
   48 89 de    mov rsi, rbx
   ```
4. The nine shots in `stairwell` change the pointer. Shots that are left go to an unused entry of the handler list. Then
   `exit(42)` starts a shell.

## Run it
`python3 solve.py` runs the exploit against the local binaries. It first copies libc and the loader to `/tmp`, where the
binaries look for them. The number of different bits depends on ASLR. It is at most nine in about half of the runs, so the
script starts again until it is.
