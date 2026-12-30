# stop

**HKCERT CTF, 2025** · pwn · stack overflow, ROP, stack pivot, seccomp

Protections: Partial RELRO, no canary, NX, no PIE (glibc 2.39)

## Challenge
The program installs a seccomp filter that kills `execve` and `execveat`, then reads twice into the same stack
buffer. A shell is not possible, so the exploit has to open and print the flag file itself.

## Bug
The second `read` takes much more than the buffer can hold:

```c
char buf[108];                 // at rbp - 0x70
read(0, buf, 0x50);
puts("I say STOP doing this!");
read(0, buf, 0x200);           // the return address is at buf + 0x78
```

## Exploit
1. The binary has no `pop rdi` gadget, but two pieces of its own code replace it. 0x401130
   (`deregister_tm_clones`) sets `rax` to 0x404040, the address of the `stdout` pointer, and returns.
   0x4012b0 in `main` copies `rax` to `rdi` and calls `puts`. This prints the pointer: libc + 0x2045c0.
2. After this `puts`, `main` runs its second `read` again. The overflow has set `rbp` to 0x404800, so the new
   input goes to `rbp` - 0x70 = 0x404790, a known address in the data page of the binary.
3. This input is a ROP chain, now also with gadgets from libc. It calls `mprotect(0x404000, 0x1000, 7)` and
   returns to a short shellcode in the same input.
4. The short shellcode reads a longer one right behind itself. That one opens `flag`, reads it and writes it to
   stdout.

## Run it
`python3 solve.py` prints the local file `flag`. It pauses once: press Enter to send the last part.

21 of 24 local runs worked. The others had a zero byte in the leaked libc address, where `puts` stops. On a normal
disk this happens in 1 of 8 runs: libc is aligned to 2 MB there, so the third byte of the address has only eight
possible values, and one of them is 0.
