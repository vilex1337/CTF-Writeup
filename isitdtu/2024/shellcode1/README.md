# shellcode1

**ISITDTU CTF Quals, 2024** · pwn · shellcode, seccomp denylist, `openat2`

Protections: Full RELRO, canary, NX, PIE

## Challenge
The program reads `flag.txt`, copies the flag to a page at a random address and clears the first copy. Then it
reads shellcode into an RWX page, installs a seccomp filter and runs the shellcode.

## Bug
The filter lists the forbidden system calls and allows all others:

```c
ctx = seccomp_init(SCMP_ACT_ALLOW);
// SCMP_ACT_KILL for: read, write, open, openat, execve, mq_open
```

`openat2` and `sendfile` are not on the list, and together they can print a file. The flag is still in
`flag.txt`, so the hidden copy in memory is not needed.

## Exploit
The shellcode makes three system calls:

1. `openat2(AT_FDCWD, "./", &how, 24)` opens the current directory as descriptor 3. `how` is a
   `struct open_how` that the shellcode builds on the stack.
2. `openat2(3, "flag.txt", &how, 24)` opens the flag file as descriptor 4.
3. `sendfile(1, 4, NULL, 0x100)` copies the file to stdout.

## Run it
`python3 solve.py` runs the exploit against the local binary and prints `flag.txt`. The process crashes after
that, because the shellcode does not exit.
