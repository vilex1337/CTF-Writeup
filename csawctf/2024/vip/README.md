# vip

**CSAW CTF Quals, 2024** · pwn · format string, PIE leak, command whitelist bypass

Protections: Full RELRO, canary, NX, PIE

## Challenge
A shell that runs a command with `popen` only if it is in a whitelist: `clear`, `exit` or `ls`. The whitelist
is a global array of four 6-byte slots, and the last slot is empty.

## Bug
The command is used as a format string:

```c
char src[10], s[32];       // src is directly below s on the stack
...
fgets(s, 32, stdin);
sprintf(src, s);           // format string, and no limit on the output
```

## Exploit
1. Send `|%28$p|`. Argument 28 is the return address of `handle_client`, which is base + 0x1461.
2. Write `s` into the empty slot at base + 0x4022. The payload is `%16$p%101c%16$n`, one filler byte, and the
   address twice (the second copy is argument 16). `%16$p` prints 14 characters and `%101c` prints 101, so
   `%16$n` writes 115, the ASCII code of `s`.
3. Write `h` to base + 0x4023 in the same way, with `%90c` (14 + 90 = 104).
4. The slot now contains `sh`, so the command `sh` is allowed and `popen` starts a shell.

The output is longer than `src`, so it overwrites `s`, the format string itself. The payload still works: when
a directive has a position (`%16$p`), glibc first parses the whole format string and reads all arguments, and
only then prints. The canary is overwritten too, but the shell starts before `handle_client` can check it.

## Run it
`python3 solve.py` runs the exploit against the local binary. In rare runs the address contains a newline byte
and `fgets` cuts the payload there: 79 of 80 local runs worked.
