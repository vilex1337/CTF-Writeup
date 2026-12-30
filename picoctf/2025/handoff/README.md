# handoff

**picoCTF, 2025** · pwn · stack overflow, shellcode, call rax gadget

Protections: Partial RELRO, no canary, no NX (executable stack), no PIE

## Challenge
The program stores up to ten recipients on the stack, each with a name and a 64-byte message. On exit it asks for
a short review. The source is in `chall.c`.

## Bug
The review is read with the wrong size:

```c
#define NAME_LEN 32
char feedback[8];
...
fgets(feedback, NAME_LEN, stdin);     // up to 31 bytes
feedback[7] = '\0';
```

There is no canary, and the return address is 0x14 bytes after the start of `feedback`.

## Exploit
1. Code in `feedback` can use only the first 7 bytes, because the program sets the next one to zero. So the real
   shellcode goes somewhere else: add ten recipients and send it as the message to recipient 9, the last one.
2. The review is `sub rsp, 0x58; jmp rsp` (6 bytes), padding, a value for the saved `rbp`, and the return address
   0x401014, which is a `call rax` in `_init`.
3. `fgets` returns the address of `feedback` in `rax`, and nothing changes `rax` before `vuln` returns. So
   `call rax` runs the review.
4. At this point `rsp` is exactly 0x58 bytes above message 9. The two instructions move it there and jump to it,
   and the shellcode runs `execve("/bin/sh", 0, 0)`.

## Run it
`python3 solve.py` runs the exploit against the local binary.
