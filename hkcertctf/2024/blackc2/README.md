# blackc2

**HKCERT CTF, 2024** · pwn · thread stack overflow, canary overwrite in thread-local storage, ROP, seccomp

Protections: Full RELRO, canary, NX, PIE, stripped (glibc 2.35)

## Challenge
The parent process sends commands (banner, getuid, pwd, echo, exit) through a pipe to a child. A thread in the
child runs them and sends back a 4-byte length and the output. A seccomp filter allows this thread only `read`,
`write`, `mmap`, `mprotect` and a few harmless calls. The parent has no filter.

## Bug
`echo` overflows a stack buffer in the child, and the parent trusts the length that the child sends:

```c
read(0, s, 0x1000);           // child thread, command "echo": char s[264]
...
read(reply_pipe, s, len);     // parent: another char s[264], len was sent by the child
```

## Exploit
1. Leak: `echo` 0x100 bytes. The program clears only these, so the reply also contains the old pointer behind
   them, the address of the thread block. libc starts 0x39c0 bytes after it.
2. The thread block is at the end of the thread's stack, 0x910 bytes after `s`. A second `echo` overwrites the
   canary on the stack and the original at `fs:0x28` with the same bytes, so the check passes.
3. The ROP chain maps executable memory at 0x13370000, reads the next command from the pipe into it and jumps
   there. This command is a short shellcode that loads a longer one from stdin.
4. The filter blocks `open` and `execve`, so the shellcode attacks the parent with a reply of 0x300 bytes. It
   contains the real canary, copied from the main thread (libc - 0x2898, the same in both processes after
   `fork`), and a second chain: `rsi` = `rdx` = 0 and a one_gadget (libc + 0xebc88).
5. The command `exit` makes `main` of the parent return into this chain: a shell without a filter.

## Run it
Steps 1 and 4 need the thread block of the main thread right below libc. On a normal disk this is no longer true
since Linux 5.18, so start the exploit from the root of the repo with `./run_local.sh hkcertctf/2024/blackc2`.

The shell comes after about 7 seconds.
