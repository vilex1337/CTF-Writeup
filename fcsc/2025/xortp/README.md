# xortp

**FCSC, 2025** · pwn · stack overflow, ROP

Protections: Partial RELRO, no canary in the program's own code, NX, no PIE, static

## Challenge
The program lists the current directory with `system("ls -ld *")`, asks for a file name and prints up to 128
bytes of that file, XORed with random bytes from `/dev/urandom`. The random bytes are never shown, so the output
alone does not reveal the file.

## Bug
The file name is read without a length limit:

```c
char filename[128];       // rbp-0x90
...
scanf("%s", filename);
```

## Exploit
The binary is static and not PIE, so all addresses are fixed. `system` is part of the binary because the program
uses it.

1. Send 0x98 bytes of padding, which reach the return address of `main`, and this chain: `ret`, `pop rdi; ret`
   (0x401f60), the address of `/bin/sh` (0x498213), `system` (0x40a3c0). The first `ret` aligns the stack to 16
   bytes. Without it, a `movaps` in `do_system` crashes before the shell starts.
2. `scanf("%s")` stops at whitespace but not at zero bytes. None of the addresses contains a whitespace byte, so
   the whole chain is read.
3. There is no file with this name, so `main` prints `Error: read_file` and returns into the chain.

## Run it
`python3 solve.py` runs the exploit against the local binary.
