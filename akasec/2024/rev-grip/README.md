# rev-grip

**AKASEC CTF, 2024** · reversing · anti-debugging, packed code, XOR

Protections: Partial RELRO, canary, NX, PIE (stripped)

## Challenge
The program prints `:3` and exits, with or without a debugger. The flag is never printed. The goal is to find
where the program hides it.

## Analysis
1. A constructor runs before `main` and calls `ptrace(PTRACE_TRACEME)` with a direct `syscall`. Under a
   debugger this call returns -1, and the program prints `:3` and exits.
2. `main` decrypts 0x8d bytes with XOR 0xf2, copies them into a new writable and executable page and calls it.
3. This hidden function builds a 28-byte string on its stack and decrypts it with XOR 0x42. The string is the
   flag, but the function returns without printing it.

## Solution
Skip the anti-debugging check in gdb and read the string after the second XOR loop:

```
catch syscall ptrace
run
continue
# the call returned -1, make it look successful
set $rax = 0
tbreak mmap
continue
# after this, rax is the address of the new page
finish
# first instruction after the XOR loop
hbreak *($rax + 0x76)
continue
x/s $rbp - 0x30
```

The last breakpoint must be a hardware one: `main` copies the code into the page after `mmap` returns, and
that would overwrite a software breakpoint.

Flag: `akasec{sh1tty_p4ck3d_b1n4ry}`
