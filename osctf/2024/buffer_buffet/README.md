# buffer_buffet

**OSCTF, 2024** · pwn · stack overflow, ret2win

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
The program reads one line and prints it back. `secretFunction` prints the flag, but nothing calls it.

## Bug
`vuln` reads the line with `gets` into a 400-byte stack buffer:

```c
char text[400];             // rbp - 0x190
puts("Enter some text:");
gets(text);                 // no length limit
printf("You entered: %s\n", text);
```

## Exploit
1. Send 0x198 bytes of padding: 0x190 for the buffer and 8 for the saved `rbp`.
2. Add 0x4011d6, the address of `secretFunction`. It is fixed because the binary has no PIE.
3. `vuln` returns into `secretFunction`.

## Run it
`python3 solve.py` runs the exploit against the local binary. The flag in this binary is a placeholder:
`OSCTF{run_this_same_script_on_server}`.
