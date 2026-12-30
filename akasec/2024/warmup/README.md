# warmup

**AKASEC CTF, 2024** · pwn · stack overflow, stack pivot, ROP

Protections: Partial RELRO, no canary, NX, no PIE (glibc 2.39)

## Challenge
The program prints the address of `puts`, reads a name into a global buffer and reads one more line into a
stack buffer. The goal is a shell.

## Bug
The second `fgets` accepts more bytes than the buffer can hold:

```c
char s[64];
printf("%p\n", &puts);
fgets(name, 512, stdin);      // global buffer at 0x404060
fgets(s, 88, stdin);          // up to 87 bytes
```

This is enough to overwrite the saved `rbp` and the return address, but there is no room for a ROP chain after
them. The chain can go into `name`, because the binary has no PIE and the address of `name` is fixed.

## Exploit
1. Compute the libc base from the printed address of `puts` (- 0x87bd0).
2. Write the ROP chain into `name`.
3. Overflow `s`: saved `rbp` = `name`, return address = 0x401280, the `leave; ret` at the end of `main`. The
   second `leave` moves `rsp` to `name`.
4. The gadget that sets `rdx` is `pop rdx; leave; ret`, so it moves the stack again. For this reason the chain
   has two parts. The first one, at the start of `name`, sets `rbp` to `name + 0x100` and `rdx` to 0, and the
   `leave` of the gadget continues at `name + 0x100`.
5. The second part sets `rdi`, `rsi` and `rax` and calls `execve("/bin/sh", 0, 0)`.

Flag: `AKASEC{1_Me44444N_J00_C0ULDve_ju57_574CK_p1V07ed}`

## Run it
`python3 solve.py` gives a shell with the local `warmup_patched`, `python3 solve.py <host> <port>` attacks a
remote one. If a libc address contains the byte 0x0a, `fgets` stops there and the run fails, so try again.
