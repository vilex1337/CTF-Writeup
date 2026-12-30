# oneshot

**M\*CTF Quals, 2024** · pwn · arbitrary write, return address overwrite, ROP with `gets`

Protections: Full RELRO, canary, NX, no PIE

## Challenge
A menu with two options: read 8 bytes from any address, as often as you like, or write 8 bytes to any address
once. The program exits right after the write. The libc is Ubuntu glibc 2.39.

## Bug
The arbitrary access is given. The hard part is that `case 2` has no `break`, so there is only one write (from
`main.c`):

```c
void arbitrary_write(size_t* addr,size_t value) {
  *addr = value;
}
...
case 2:
  ...
  arbitrary_write(addr,val);
case 3:
  exit(0);
```

## Exploit
1. The binary has no PIE, so read the GOT entry of `printf` at 0x403fc8. This gives the libc base.
2. Read `environ` from libc. It holds a stack address, and the return address of `arbitrary_write` is stored
   at `environ - 0x180`.
3. Use the one write to put the address of `gets` there. When `arbitrary_write` returns into `gets`, rdi still
   holds its first argument, which is the address of this same stack slot. So `gets` reads a line onto the
   stack, exactly where the program is returning.
4. Send a ROP chain as that line. The first 8 bytes cover the slot that was already used. The rest runs when
   `gets` returns: `pop rdi; ret`, the address of `/bin/sh`, `system`.

## Run it
`python3 solve.py local` gives a shell with the local `oneshot_patched`.
