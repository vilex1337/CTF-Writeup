# shellcode3

**HKCERT CTF, 2024** · pwn · shellcode, byte filter bypass, thread-local storage

Protections: Full RELRO, canary, NX, PIE (glibc 2.35)

## Challenge
The program reads up to 99 bytes of shellcode into a page at the fixed address 0x13370000, checks them with a
filter and jumps there. Before the jump it clears almost all registers, including `rsp`.

## Bug
The filter bans one byte, and the page is only executable when the code runs, so it cannot change itself:

```c
for (i = 0; i <= 99; i++)
  if (code[i] == 0x0f)                // first byte of syscall (0f 05) and sysenter (0f 34)
    exit(1);
mprotect(code, 0x64, PROT_EXEC);
```

This only stops system call instructions inside the shellcode. The code in libc can still make system calls,
and the `fs` base is not cleared. It points to the thread block, which is mapped next to libc.

## Exploit
1. Load `fs:[8]`. This is the pointer to the DTV, a table for thread-local storage that the loader puts in the
   same mapping as the thread block, right below libc. libc starts 0x1ea0 bytes after it.
2. Set `rsp` to this pointer - 0x18. The memory is writable, and the stack is aligned as after a `call`.
3. Set `rdi` to `/bin/sh` in libc (+ 0x1d8678) and jump to `system` (+ 0x50d70).

## Run it
Step 1 needs the thread block right below libc. On a normal disk this is no longer true since Linux 5.18, so start
the exploit from the root of the repo with `./run_local.sh hkcertctf/2024/shellcode3`.
