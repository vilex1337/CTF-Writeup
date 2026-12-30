# thejumps

**NahamCon CTF, 2025** · pwn · Linux kernel, stack overflow, ret2shellcode, canary leak

Protections: SMEP, SMAP, KPTI, stack canary, no KASLR (Linux 5.4.0)

## Challenge
`thejumps.ko` adds `/proc/shellcode_device`, readable and writable for every user. Reads and writes go through
`proc_data`, a 0x400-byte buffer in the kernel. The module allocates it as executable memory.

## Bug
Both directions also copy through a 32-byte array on the stack, with the length that the user asked for:

```c
// read, up to 0x400 bytes
memcpy(proc_data, stack_buf, count);
copy_to_user(ubuf, proc_data, count);

// write, up to 0x3ff bytes
copy_from_user(proc_data, ubuf, count - 1);
memcpy(stack_buf, proc_data, count);
```

So a read leaks the stack, and a write overflows it.

## Exploit
1. Read 0x50 bytes: this includes the canary at offset 0x20 and the saved registers.
2. Write them back with a new return address, and shellcode at offset 0xa0. Without KASLR, `proc_data` is always at
   0xffffc90000025000, so the return address is 0xffffc900000250a0. SMEP does not help here, because this is kernel memory.
3. The shellcode calls `commit_creds(&init_cred)`, moves `rsp` to the user registers that the system call saved, and
   returns with `swapgs; iretq`.
4. With KPTI, the CPU still uses the page tables of the kernel at this point, and user code is not executable there. The
   process gets a SIGSEGV as soon as it is back in user mode. The exploit has registered its `get_shell` function as the
   handler for this signal, so the crash itself starts the root shell.

## Run it
`./boot.sh` builds `exp.c`, adds it to the file system of the challenge and boots the kernel in QEMU. Run `/exp` in the VM.
The build needs `-fcf-protection`, because the exploit skips the first 8 bytes of its shellcode function (`endbr64;
push rbp; mov rbp, rsp`). The network card in `boot.sh` is needed too: without it, `proc_data` gets another address.
