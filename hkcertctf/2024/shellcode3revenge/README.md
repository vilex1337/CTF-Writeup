# shellcode3revenge

**HKCERT CTF, 2024** · pwn · shellcode, byte filter bypass, thread-local storage

Protections: Full RELRO, canary, NX, PIE (glibc 2.35)

## Challenge
This is [shellcode3](../shellcode3/README.md) with a stricter filter. The program reads up to 99 bytes of
shellcode into a page at the fixed address 0x13370000, checks them, clears almost all registers, including
`rsp`, and jumps there.

## Bug
The filter now also bans 0xcd, the first byte of `int 0x80` (cd 80):

```c
for (i = 0; i <= 99; i++)
  if (code[i] == 0x0f || code[i] == 0xcd)
    exit(1);
mprotect(code, 0x64, PROT_EXEC);
```

The shellcode cannot contain a system call instruction any more, but it can still jump to libc. The `fs` base
is not cleared, and it points to the thread block, which is mapped next to libc.

## Exploit
The script is the same as for shellcode3, because it never needed a system call instruction:
1. Load `fs:[8]`, the pointer to the DTV (a table for thread-local storage). libc starts 0x1ea0 bytes after it.
2. Set `rsp` to this pointer - 0x18, which is writable and aligned as after a `call`.
3. Set `rdi` to `/bin/sh` in libc (+ 0x1d8678) and jump to `system` (+ 0x50d70).

## Run it
Step 1 needs the thread block right below libc. On a normal disk this is no longer true since Linux 5.18, so start
the exploit from the root of the repo with `./run_local.sh hkcertctf/2024/shellcode3revenge`.
