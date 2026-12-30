# babypwn2

**UofTCTF, 2025** · pwn · stack overflow, shellcode, stack address leak

Protections: Partial RELRO, no canary, no NX (executable stack), no PIE

## Challenge
The program prints the address of its stack buffer and reads one line of text. There is no function that
prints the flag, so the goal is a shell.

## Bug
`fgets` may write 128 bytes into a 64-byte buffer:

```c
char buffer[64];
printf("Stack address leak: %p\n", buffer);
fgets(buffer, 128, stdin);
```

There is no canary, and the stack is executable.

## Exploit
1. Read the address of `buffer` from the output. ASLR moves the stack in every run, so this leak is needed.
2. Put an `execve("/bin/sh", 0, 0)` shellcode at the start of the buffer.
3. Fill up to 0x48 bytes: 64 for the buffer and 8 for the saved `rbp`. The filler bytes are never executed.
4. Write the address of `buffer` over the return address. The function returns into the shellcode.

## Run it
`python3 solve.py` runs the exploit against the local binary. 297 of 300 local runs worked. It fails when the
leaked address contains a newline byte, because `fgets` stops there.
