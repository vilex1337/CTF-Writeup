# babybof

**UofTCTF, 2026** · pwn · stack overflow, strlen check bypass, ret2win

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
The program asks for a name and prints a greeting. The function `win` calls `system("/bin/sh")`, but nothing
calls `win`.

## Bug
The length check comes after `gets` and uses `strlen`:

```c
char s[16];
gets(s);
if (strlen(s) > 0xe) {
  puts("Thats suspicious.");
  exit(1);
}
```

`gets` stops only at a newline, but `strlen` stops at the first zero byte. An input that starts with a zero
byte has length 0 for the check and can still overflow the buffer.

## Exploit
1. Send 0x10 zero bytes for the buffer and 8 bytes for the saved `rbp`.
2. Overwrite the return address with 0x4011fe. `win` starts at 0x4011f6, but the exploit skips its
   `endbr64; push rbp; mov rbp, rsp`. This keeps the stack aligned to 16 bytes. With Ubuntu's glibc 2.35 and
   2.39, `system` crashes if the return goes to 0x4011f6.

## Run it
`python3 solve.py` runs the exploit against the local binary.
