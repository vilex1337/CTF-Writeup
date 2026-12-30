# profcom

**WannaGame Championship, 2024** · pwn · shellcode, seccomp denylist, thread-local storage

Protections: Full RELRO, canary, NX, PIE

## Challenge
The program runs up to 125 bytes of shellcode, which must read the file `flag` and send it back. Before that,
the program takes away what a shellcode normally uses:
- stdout is copied to a random descriptor (`rand() & 0xffff`, seeded from `/dev/urandom`), then descriptors 0,
  1 and 2 are replaced by `/dev/null`.
- A short stub clears all general purpose registers, including `rsp` and `rbp`.
- The code page is not writable, and a seccomp filter kills 20 system calls, such as `open`, `read`, `write`,
  `execve`, `dup2`, `mmap` and `mprotect`.

## Bug
The filter is a denylist and it misses `openat`, `preadv2` and `writev`. The stub also does not clear the `fs`
base, so the shellcode can still read the thread block of glibc, and this block contains a pointer to the
stack. The random descriptor is a local variable of `main`, so a stack pointer is enough to find it.

## Exploit
1. Load `fs:0x300`. In glibc 2.39 this is `cleanup_jmp_buf`, a pointer into the stack frame of the function
   that called `main`.
2. Set `rsp` to this pointer + 0x300, so that `push` works again without touching the frame of `main`.
3. Call `openat(AT_FDCWD, "flag", 0)`, then `preadv2(fd, iov, 1, 0, 0, 0)`, with the path and the `iovec`
   pushed on the stack.
4. The random descriptor is stored 0x50 bytes below the address in `fs:0x300`. Load it and call
   `writev(fd, iov, 1)`.

## Run it
`python3 solve.py local` prints the flag, then the process crashes because the shellcode does not exit. It
needs glibc 2.39 (Ubuntu 24.04, as in the Dockerfile), a file named `flag` next to `pro`, and
`ulimit -n 65536`: with the usual limit of 1024, copying stdout to the random descriptor fails most of the
time.
