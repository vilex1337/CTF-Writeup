# immutable

**HackTheon Sejong 2026** · pwn · stack overflow, overwriting a local variable

Protections: Full RELRO, canary, NX, PIE

## Challenge
The program reads one word into a 0x80-byte stack buffer, then starts `/bin/sh` if a local integer equals
`0xdeadbeef`. The program never assigns a value to that integer. The goal is to get the shell.

## Bug
`scanf("%s")` has no length limit, so the input can run past the end of the buffer. The relevant part of the
decompiled `main`, with names added:

```c
char buf[0x80];             // rbp-0x90
int check;                  // rbp-0x10, never assigned

scanf("%s", buf);           // no length limit
if (check == 0xdeadbeef)
    system("/bin/sh");
```

`check` sits directly after `buf`. The stack canary is at `rbp-0x8`, behind both of them.

## Exploit
1. Send 0x80 bytes to fill `buf`.
2. Append `0xdeadbeef` as four little-endian bytes. They land on `check`. None of them is a whitespace
   byte, so `%s` does not stop early.
3. Send nothing more. `scanf` ends the string with a zero byte at `rbp-0xc`, which is unused padding, so the
   canary stays intact.

PIE does not matter here: the program calls `system` itself, so the exploit needs no address.

## Run it
`python3 solve.py` runs against the local `./immutable`, `python3 solve.py HOST PORT` against a remote service.
