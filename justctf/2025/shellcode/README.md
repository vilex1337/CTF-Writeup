# shellcode

**justCTF, 2025** · pwn · format string, shellcode

Protections: Full RELRO, canary, NX, PIE, stripped

## Challenge
The program maps one page that is readable, writable and executable. It then reads format strings in a loop,
up to 15 characters each, and passes each one to `fprintf` on `/dev/null`, so nothing is printed back. An
empty line ends the loop, and the program calls a pointer into the page.

## Bug
The input is the format string, and `fprintf` can reach `addr`, the pointer into the page, on the stack:

```c
addr -= 2;                       // addr was the start of the page
while (1) {
  fgets(s, 16, stdin);           // the newline is removed
  if (!s[0]) break;
  addr += 2;
  fprintf(stream, s);            // stream is /dev/null
}
return addr();
```

## Exploit
1. `addr` is on the stack where `fprintf` looks for its argument number 6. `%<n>c%6$hn` therefore writes the
   2-byte value n to the page. No address has to be leaked.
2. `addr` moves 2 bytes forward in every round, so 24 strings write a 48-byte `/bin/sh` shellcode.
3. The final call uses the last value of `addr`, not the start of the page. The 25th string therefore writes
   `EB CE`, a short jump back to the start of the shellcode.
4. An empty line ends the loop. The program calls the jump, and the shellcode starts a shell.

## Run it
`python3 solve.py` runs the exploit against the local binary.
