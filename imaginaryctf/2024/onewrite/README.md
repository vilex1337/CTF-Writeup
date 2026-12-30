# onewrite

**ImaginaryCTF 2024** · pwn · arbitrary write, libc GOT, pointer guard, exit handlers

Protections: Full RELRO, canary, NX, PIE

## Challenge
The program prints the address of `printf`, asks for an address, writes one line of input there, prints `bye`
and returns. The libc is Ubuntu glibc 2.35.

## Bug
The write goes to any address and can be 0x2ff bytes long (decompiled):

```c
printf("%p\n> ", printf);
scanf("%p%*c", &s);
fgets(s, 0x300, stdin);
puts("bye");
```

## Exploit
Only the libc address is known, so every write goes to libc or to the memory right below it. This libc has
Partial RELRO, so its own GOT is writable.

1. Turn one write into many. `puts` calls `strlen` through the GOT of libc, so point that entry
   (libc + 0x219098) at a gadget that ends in `call r13`. The libc start-up code left the address of `main` in
   r13, so every `puts("bye")` now starts `main` again.
2. Overwrite the pointer guard. libc stores exit handlers as pointers mixed with a secret from `fs:0x30`.
   Thread-local storage sits just below libc, so fill that area with a known value.
3. Write a fake handler list over `initial` (libc + 0x21af00). It has one entry of type 4 (`ef_cxa`): the
   address of `system`, XORed with the known value and rotated left by 0x11, with `/bin/sh` as its argument.
4. Point the `strlen` entry at `exit`. The next `puts` calls `exit`, which runs the fake handler.

## Run it
`python3 solve.py run` gives a shell with the local `vuln_patched`.

Step 2 needs thread-local storage right below libc. That is true on Linux 5.15 and 6.1. It fails on 7.4, which
aligns libc to 2 MB. There, run it from a tmpfs mounted with `huge=never` (inside `unshare -Urm` this does not
need root).
