# state-change

**LA CTF, 2025** · pwn · stack overflow, stack pivot, ret2win

Protections: Full RELRO, no canary, NX, no PIE

## Challenge
`win()` prints the flag, but only if the global variable `state` is 0xf1eeee2d. `main` sets `state` to
0xdeaddead and then calls `vuln()`, which asks for a name.

## Bug
`fgets` may write 0x30 bytes into a buffer of 0x20 bytes:

```c
char local_buf[0x20];
puts("Hey there, I'm deaddead. Who are you?");
fgets(local_buf, 0x30, stdin);
```

The extra bytes cover the saved `rbp` and the return address, but there is no room for a longer chain.

## Exploit
1. First input: 0x20 bytes of filler, `state + 0x18` as the saved `rbp`, and `vuln + 12` as the return
   address. This is just after the prologue, so `vuln` asks again and uses the new `rbp`.
2. `local_buf` is at `rbp - 0x20`, so the second `fgets` writes to `state - 8`. The first `fgets` took only
   0x2f bytes and left one NUL byte in the input. This byte comes first now, so the second input starts with 7
   bytes of filler instead of 8.
3. The second input sets `state` to 0xf1eeee2d. It also puts a saved `rbp` at `state + 0x18` and the address
   of `win` at `state + 0x20`.
4. The `leave; ret` at the end of `vuln` moves the stack to this place and returns into `win`. The unused
   array `buf[0x500]` is directly before `state` and gives `win` room for its stack frame.

## Run it
`python3 solve.py` runs the exploit against the local binary and prints the flag.
