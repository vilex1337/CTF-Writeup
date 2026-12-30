# babypwn

**UofTCTF, 2025** · pwn · stack overflow, ret2win

Protections: Partial RELRO, no canary, no NX (executable stack), no PIE

## Challenge
The program prints the address of `secret` and reads one line of text. `secret` runs `/bin/cat flag.txt`, but
nothing calls it.

## Bug
`fgets` may write 128 bytes into a 64-byte buffer:

```c
char buffer[64];
fgets(buffer, 128, stdin);
```

There is no canary, so the return address can be overwritten.

## Exploit
1. Send 0x48 bytes: 64 for the buffer and 8 for the saved `rbp`.
2. Then send 0x401166, the address of `secret`. The binary has no PIE, so this address never changes.
3. `vulnerable_function` returns into `secret`, which prints the flag.

## Run it
`python3 solve.py` runs the exploit against the local binary.
