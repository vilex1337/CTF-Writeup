# wall

**AlpacaHack Round 6 (Pwn), 2024** · pwn · off-by-one null byte, stack pivot, GOT overwrite

Protections: Partial RELRO, no canary, NX, no PIE (glibc 2.35)

## Challenge
The program reads a message into a global buffer and a name into a 128-byte stack buffer, then prints both.
The flag file has an unpredictable name, so the goal is a shell.

## Bug
`%128[` stores up to 128 characters and then a terminating zero, so a full name writes one byte too many:

```c
char name[128];
printf("What is your name? ");
scanf("%128[^\n]%*c", name);
```

The saved `rbp` is right behind `name`, so the zero clears the lowest byte of `main`'s frame pointer.

## Exploit
1. Fill `name` with eight copies of the pair 0x404080 (`message`), 0x40118c. The changed frame pointer often
   points back into `name`, and then `leave; ret` at the end of `main` loads `rbp` and the return address from
   this payload.
2. 0x40118c is inside `get_name`, just after `rdi` is set for the first `printf`. So `rdi` still has the value
   that the last `printf` left behind: a stack address where glibc stored a pointer to `funlockfile`. This
   `printf` prints the pointer, which gives the libc base.
3. `get_name` goes on and calls `scanf` on `rbp-0x80`. With `rbp` = 0x404080 that is 0x404000, the GOT.
4. Send 8 unused bytes over `setbuf`, a one-gadget (libc + 0xebd3f) over `printf`, and zero over `scanf`. The
   gadget calls `execve("/bin/sh", rbp-0x50, [rbp-0x70])`. `rbp-0x70` is the `scanf` entry, so `envp` is NULL.
5. The next `printf` in `get_name` runs the gadget.

ASLR picks the byte that gets cleared. For 8 of its 16 possible values the frame pointer lands in the payload,
and for 3 of those 8 the new `printf` call overwrites the `funlockfile` pointer before printing it. That
leaves 5 of 16, so about one run in three works.

## Run it
`python3 solve.py local`. Repeat it until you get a shell: a failed run crashes or hangs.
