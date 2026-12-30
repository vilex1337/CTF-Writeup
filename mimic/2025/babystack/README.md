# babystack

**Qiangwang Mimic Defense CTF, 2025** · pwn · stack overflow, variable overwrite

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
The program reads two inputs, `flag1` and `flag2`, and prints them. Then it starts a shell if a local variable
is equal to 0x1337abc. The variable is set to 0xabc1337 at the start, and no code changes it.

## Bug
The second `read` accepts 8 bytes more than its buffer holds:

```c
char flag1[0x18];
char flag2[0xf8];
long check = 0xabc1337;       // directly after flag2 on the stack
...
read(0, flag1, 0x18);
read(0, flag2, 0x100);
if (check == 0x1337abc)
  system("/bin/sh");
```

## Exploit
1. Send 0x18 bytes for `flag1`. The content does not matter.
2. Send 0xf8 bytes of filler for `flag2` and then 0x1337abc as an 8-byte number. It replaces `check`, and the
   program starts a shell.

## Run it
`python3 solve.py` runs the exploit against the local binary.
