# retire

**UTCTF, 2025** · pwn · stack overflow, format string, shellcode

Protections: Partial RELRO, no canary, no NX (executable stack), no PIE (glibc 2.23)

## Challenge
The program reads one line, replaces each letter with its mirror in the alphabet (`a` becomes `z`, `b` becomes
`y`) and prints the result.

## Bug
`gets` does not limit the input, and `printf` uses it as the format string:

```c
char buf[48];
char *p = buf;
gets(buf);
for (i = 0; p[i]; i++) { ... }   // replaces the letters in place
printf(buf);
```

## Exploit
1. The loop would turn `%17$p` into `%17$k`. But `p` lies behind `buf`, at offset 0x30, so the overflow can
   change it. With 0x601800, the address of a zero byte in the data page, the loop ends at once.
2. First input: `|%17$p|`, the new `p`, and the address of `main` as return address (offset 0x48). `printf`
   prints a stack address, and `main` runs a second time.
3. Second input: shellcode for `execve("/bin/sh")`, the same `p` so that the loop does not change the shellcode,
   and the address of `buf` as return address. In this run `buf` is 0x120 bytes below the leaked address.

## Run it
`python3 solve.py` runs the exploit against the local binary. `gets` stops at a newline, so a run fails if the
address of `buf` contains the byte 0x0a: 597 of 600 local runs worked.
