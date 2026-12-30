# vds

**M\*CTF Quals, 2024** · pwn · shellcode, seccomp blacklist bypass, `openat2`

Protections: Partial RELRO, no canary, NX, PIE

## Challenge
A small "VM" service. Option 1 forks a child that reads x86-64 machine code with `fgets` into an RWX region of
0x4000 bytes and runs it. Before that, the child installs a seccomp filter that should stop it from opening
files or starting programs. The goal is to read `flag.txt` anyway.

## Bug
The filter allows every syscall by default and only blocks a short list. From `server/multiprocessing.c`:

```c
int syscall_blacklist[] = {SCMP_SYS(open),SCMP_SYS(openat),SCMP_SYS(execve),
                           SCMP_SYS(fork),SCMP_SYS(vfork),SCMP_SYS(execveat)};
scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
```

`openat2` (syscall 437, added in Linux 5.6) also opens files, and it is not on the list.

The binary in the handout does not match this source exactly: its list has `prctl` but not `open`, so plain
`open` works there too. `openat2` is missing from both lists.

## Exploit
The shellcode makes three syscalls:

1. `openat2(AT_FDCWD, "./", &how, 24)` opens the current directory as fd 3. `how` is a `struct open_how` built
   on the stack, with flags = 0 for read-only.
2. `openat2(3, "flag.txt", &how, 24)` opens the flag inside that directory as fd 4.
3. `sendfile(1, 4, 0, 0x100)` copies it to stdout.

`fgets` stops at a newline, so the shellcode must not contain the byte 0x0a. Zero bytes are fine. Nothing ends
the shellcode cleanly, so the child crashes afterwards, but the flag is already printed.

## Run it
`python3 solve.py local` prints the local `flag.txt`.
