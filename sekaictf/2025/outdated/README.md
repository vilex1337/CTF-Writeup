# outdated

**SekaiCTF, 2025** · pwn · MIPS, out-of-bounds write, global pointer overwrite

Protections: Full RELRO, canary, NX, PIE, MIPS, stripped (musl libc)

## Challenge
A 32-bit little-endian MIPS program. It prints the address of `main`, reads a name into the global buffer
`game_name`, and lets the user change the reward of one level. At the end it calls `puts` and `exit`.

## Bug
The level is a signed `int` and is not checked. This gives one 16-bit write at any distance from the array on
the stack:

```c
short rewards[10];              // at $fp + 0x28
scanf("%d%*c", &level);
scanf("%hu%*c", &reward);
rewards[level] = reward;
```

## Exploit
Position-independent MIPS code finds functions and strings through the GOT, relative to the register `$gp`.
`main` reloads `$gp` from its stack frame after every call. The saved value is at `$fp + 0x10`, which is
`rewards[-12]`.

1. Overwrite the low 16 bits of the saved `$gp`, so that it is 0x90 higher. For the last two calls, `main`
   then reads `game_name` instead of the GOT: word 0x13 is used as `puts`, word 9 as `exit`, and word 0 plus
   0x118c is the string for `puts`.
2. First round: call `puts_blue`, a function of the program, on the GOT entry of `__libc_start_main`. This
   prints a libc address. `exit` is replaced by `main`, so the program starts again.
3. Second round, with the same write: `puts` is replaced by `system`, and the string is `/bin/sh` inside
   `game_name`.

The real GOT never changes, so Full RELRO does not stop this.

## Run it
`python3 solve.py` runs the exploit against the local binary. `qemu-user` is needed, because the binary is
MIPS.
