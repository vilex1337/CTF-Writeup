# childcode

**HKCERT CTF, 2025** · pwn · restricted shellcode, seccomp denylist, thread-local storage

Protections: Full RELRO, canary, NX, PIE, stripped

## Challenge
The program reads up to 0xff9 bytes of shellcode into a page at a random address and checks every byte. Then it
removes the write permission, installs a seccomp filter and runs the code.

## Bug
0xcd is the inverse of 5 modulo 256, so the check only accepts bytes that are multiples of 5:

```c
if ((unsigned char)(0xcd * code[i]) > 0x33)
  exit(1);
```

`syscall` (0f 05) passes. The seccomp filter is a denylist: it kills `open`, `read`, `write`, `execve`, `mmap`,
`mprotect` and seven others, but not `openat`, `pread64` and `writev`.

## Exploit
1. Numbers: `imul eax, ebx, 0` clears `rax`, and `add rax, imm32` adds a value with allowed bytes. `inc eax`
   (ff c0) is not allowed, so the last 1 to 4 are added in memory: swap `rax` with `fs:[0]`, clear `rax`, run
   `inc dword ptr fs:[rax]` as often as needed, and swap back.
2. Stack: `fs:[0]` contains the address of the thread block. Swapping it with `rsp` moves the stack there, so
   everything that is pushed has a known offset from `fs`.
3. File name: "flag" is 0x67616c66 = 0x64646969 + 3 * 0x00ff00ff. Push it, and build its address in `fs:[0]`.
4. Call `openat(AT_FDCWD, "flag", 0, 0)`, `pread64(fd, buf, 0x100, 0)` and `writev(1, iov, 1)`. Two pushes
   create the `iovec`.

## Run it
`python3 solve.py` prints the local file `flag`. The program crashes after that, because the shellcode does not
exit.
