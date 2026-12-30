# formatstring

**corCTF, 2024** · pwn · format string, uninitialized stack memory, libc leak

Protections: Full RELRO, canary, NX, PIE (glibc 2.31)

## Challenge
Option 1 reads up to 3 characters and prints them. Option 2 reads an address and calls it with `"/bin/sh"` as the
argument, so one libc address is enough for a shell.

## Bug
```c
char buf[4];
scanf("%3s", buf);
printf("Here: ");
printf(buf);
```

The input is the format string. Three characters are too short to choose a stack position, as in `%9$p`. The
first conversion takes its argument from the register `rsi`, which still holds an old value.

## Exploit
1. `stdout` is unbuffered, so `printf` builds its output in a temporary buffer on the stack. After
   `printf("Here: ")`, `rsi` still holds the address of this buffer.
2. With the format `a%s`, `printf` writes `a` to the start of the same buffer and then copies the text at `rsi`
   right behind it. This copy overlaps itself: the first rounds fill the text with `a`, and after that the old
   text moves up by one byte per round.
3. The buffer is not cleared, and each `scanf` leaves a pointer to `_IO_2_1_stdin_` at its offset 0x1e18 (7704).
   After about 7700 rounds the `a` characters are right in front of the pointer, and `%s` prints both.
4. Subtract 0x1ec980 to get the libc base, and send the address of `system` to option 2.

## Run it
`python3 solve.py` runs the exploit against the local binary. The script reads the pointer up to the next `1`,
the start of the menu, so a run fails if the address contains that byte (0x31) or a zero byte: 412 of 420 local
runs worked.
