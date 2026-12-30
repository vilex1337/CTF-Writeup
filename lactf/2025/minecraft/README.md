# minecraft

**LA CTF, 2025** · pwn · stack overflow, stack pivot, ROP, GOT overwrite

Protections: Partial RELRO, no canary, NX, no PIE (glibc 2.36)

## Challenge
A text menu in the style of Minecraft. "Singleplayer" asks for a world name and a game mode, sleeps for 4
seconds and then offers to go back to the menu or to exit.

## Bug
The world name is read with `gets`:

```c
char world_name[64];
scanf(" ");
gets(world_name);
```

The saved `rbp` is 0x40 bytes after the start of the buffer. `main` returns when the player chooses "Exit".

## Exploit
1. Set the saved `rbp` to 0x404a00, in `.bss`, and return to `main + 8`, just after the prologue. `main` runs
   again with its buffer at a known address, 0x4049c0.
2. There is no `pop rdi` gadget. The end of `read_int` (`mov eax, [rbp-4]; leave; ret`) loads the address of
   `puts@got` from the buffer, and `mov rdi, rax; call puts` in `main` prints the libc address stored there.
3. `main` continues with `rsp` only 0x30 bytes above the buffer, so the next `gets` overwrites its own return
   address, at offset 0x28. This sets `rbp` to 0x404b00 and enters `main + 8` again.
4. Set the saved `rbp` to 0x404048 and return to 0x40125f, where `main` calls `gets`. The buffer is
   `rbp - 0x40`, so the next world name overwrites the GOT from 0x404008 on: `/bin/sh` in the entry of
   `setbuf`, then `system` in the entry of `gets`. `scanf`, `exit` and `sleep` keep their real addresses.
5. In the next round, `gets(rbp - 0x40)` is `system("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary. The sleeps make it take about 20 seconds.
