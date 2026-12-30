# thebypass

**TFC CTF, 2024** · pwn · stack overflow in a thread, TLS canary overwrite, one_gadget

Protections: Partial RELRO, canary, NX, no PIE (glibc 2.35)

## Challenge
The program asks for a length and starts a thread, which reads that many bytes into a 32-byte buffer.

## Bug
The user chooses the length and nothing checks it:

```c
char buf[32];                    // in game(), the thread
read(0, buf, len);               // len comes from scanf("%d") in get_len()
```

A new thread has its stack and its thread-local storage (TLS) in one mapping. Here the TLS block starts 0x820
bytes after `buf`. It holds the reference value of the canary, so one long overflow can replace both copies.

## Exploit
1. Write the same value, 0x404600, to the canary on the stack (`buf + 0x28`) and to `fs:0x28` (`buf + 0x848`).
2. The overflow also replaces the thread-local data in between, and glibc still uses three of these values.
   After the `read` system call, libc clears a flag at offset 0x972 from the thread pointer in `fs:0x10`. The
   value 0x404600 keeps this write inside the data page. `thread_arena` at `fs - 0x38` must be 0, because the
   next `pthread_create` calls `calloc`, which would use any other value as a pointer. `scanf` needs the
   locale pointer at `fs - 0x90`. It becomes 0x3fe4d0, a place in the binary where the character-table field
   happens to hold a readable address.
3. ROP chain: `pop rdi; ret`, `read@GOT`, then 0x4013cf, the `call puts` in `main`. It prints the libc address
   of `read`, and the thread goes on with the code of `main`. The saved `rbp` is 0x404800, a writable address.
4. `main` asks for the option and the length again. In the fake character table a newline is not a space, so
   `scanf("%d")` fails on the newline after the option. `get_len` then returns old stack data, the upper half
   of a pointer (0x7f..), which is large enough as a length.
5. The next thread gets a copy of the forged canary. The second overflow only needs 0x404600 as canary, then
   `pop r12; pop r13; ret` with two zeros and a one_gadget (libc + 0xebce2).

## Run it
`python3 solve.py` runs the exploit against the local binary.
