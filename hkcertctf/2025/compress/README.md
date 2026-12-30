# compress

**HKCERT CTF, 2025** · pwn · out-of-bounds heap write, fake musl FILE structs, shellcode

Protections: Full RELRO, canary, NX, PIE, stripped (musl 1.1.24)

## Challenge
The program has one heap chunk of 0x40 bytes. "SHOW" prints it and "ADD" writes to it at a chosen offset. Each
works only once. A seccomp filter blocks `execve`.

## Bug
"ADD" checks only the low byte of the offset, then uses its low 16 bits as the length:

```c
if ((unsigned char)offset > 0x20) _exit(0);
read(0, chunk + offset, (unsigned short)offset);
```

-0x31e0 is 0xffffce20. It passes the check and allows 0xce20 bytes, starting far below the chunk.

## Exploit
1. "SHOW" the new chunk. It still contains a pointer from the allocator, which is libc + 0x292e50.
2. musl gives the unused end of its own data pages to `malloc`, so the chunk is at a fixed distance behind the
   `stdin` and `stdout` structs of libc. "ADD" replaces both structs and writes a shellcode behind them.
3. In the fake `stdout`, the `write` callback is `mprotect` and the buffer has 11 free bytes. The next message
   of the program fills them exactly, so the callback is not used yet.
4. The fake `stdin` has one byte left, which is not a valid choice. `puts("invalid choice")` finds a full buffer
   and calls `write(stdout, text, 14)`, now `mprotect(stdout, text, 14)`. musl rounds the address down to a
   page. 14 is the length of the text, but also PROT_WRITE | PROT_EXEC | PROT_SEM. The size is a pointer, so
   the call fails at the first gap in memory, but by then the data pages of libc are already executable.
5. The next `scanf` calls the `read` callback of `stdin`: the shellcode. It opens `flag` and prints it.

## Run it
`python3 solve.py` prints the local file `flag`. After that the program crashes.
