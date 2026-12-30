# syscall

**UIUCTF, 2024** · pwn · shellcode, seccomp filter bypass

Protections: Full RELRO, canary, PIE, executable stack

## Challenge
The program reads up to 175 bytes into a stack buffer, installs a seccomp filter and calls the buffer as code.
It says that the flag is in `flag.txt`, in the same directory as the binary.

## Bug
The filter is a denylist. It kills `read`, `write`, `open`, `pread64`, `readv`, `sendfile`, `fork`, `execve`,
`splice`, `preadv`, `pwritev` and `execveat`. `openat` can still open the flag and `preadv2` can still read
it.

For the output there is `writev`, which has its own rule ([full filter](writeup/image.png)):

```
0018: A = fd >> 32
0019: if (A > 0x0) goto 0023         // 0023: ALLOW
0020: if (A != 0x0) goto 0024        // 0024: KILL
0021: A = fd
0022: if (A <= 0x3e8) goto 0024
```

The filter compares the whole 64-bit argument and wants a value above 1000, but the kernel uses only the low
32 bits as the file descriptor. `0x100000001` passes the check and still writes to descriptor 1, which is
stdout.

## Exploit
The shellcode is 150 bytes long and makes three system calls:
1. `openat(AT_FDCWD, "./flag.txt", 0)`, with the path pushed on the stack. It returns descriptor 3.
2. `preadv2(3, iov, 1, 0, 0, 0)` reads 0x50 bytes. The `iovec` is also built on the stack. Before this, `rsp`
   is moved up by 0x1337, away from the shellcode, which is on the stack too.
3. `writev(0x100000001, iov, 1)` prints the same buffer.

## Run it
`python3 solve.py run` attacks the local binary and prints `flag.txt`.

Vietnamese version: [writeup/writeup.md](writeup/writeup.md)
