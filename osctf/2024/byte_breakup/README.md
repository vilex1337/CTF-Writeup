# byte_breakup

**OSCTF, 2024** · pwn · stack overflow, ROP

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
The program asks for a password and always answers `Wrong password`. It never compares the input with anything, so
the goal is to control the return address.

## Bug
`vuln` reads the line with `gets` into a 32-byte stack buffer:

```c
char buf[32];               // rbp - 0x20
puts("Enter the password: ");
gets(buf);                  // no length limit
puts("Wrong password\n");
```

## Exploit
The return address is 0x28 bytes after the start of `buf`. The binary has no PIE, so all addresses are fixed, and
it contains everything the chain needs:

1. `pop rdi; ret` at 0x4012bb, inside `__libc_csu_init`.
2. The string `/bin/sh` at 0x404048, in the global variable `whatsThis`.
3. A call of `system` at 0x401257, in the unused function `soClose`. That function runs `/bin/ls`, so the chain
   jumps to the `call` instruction itself, after the code that sets `rdi`.

The payload is 0x28 bytes of padding and these three addresses. Because the chain uses the `call` and not the PLT
entry, `system` starts with the stack alignment that the ABI expects.

## Run it
`python3 solve.py` runs the exploit against the local binary.
