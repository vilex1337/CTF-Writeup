# babykernel

**UIUCTF, 2025** · pwn · Linux kernel, use after free, tty_struct, stack pivot, ROP

Protections: KASLR, SMEP, SMAP (Linux 6.6.16)

## Challenge
`vuln.ko` adds `/dev/vuln`, with one global buffer. The user can allocate it with any size, free it, read it and write it.

## Bug
The free command does not clear the pointer, so reads and writes still work on the freed memory:

```c
case FREE: {
    if (!buf) {
        return -EFAULT;
    }
    kfree(buf);
    break;
}
```

## Exploit
1. Allocate 0x2e0 bytes, free them, then open `/dev/ptmx` 256 times. One of the new `tty_struct` objects takes the freed
   memory.
2. Read it. `ops` at offset 0x20 points into the kernel image and gives the KASLR base. The list pointer at offset 0x40
   points to itself and gives the address of the object.
3. Write a fake `tty_struct`. `ops` now points into the object, so that the entry for `ioctl` is a `leave; ret` gadget.
4. Call `ioctl` on every open tty. At that moment `rbp` holds the address of the `tty_struct`, so `leave; ret` moves the
   stack into the object. The value at offset 8, `add rsp, 0x28; ret`, then jumps over the fields that are in use.
5. The ROP chain starts at offset 0x38: `commit_creds(&init_cred)`, then the end of
   `swapgs_restore_regs_and_return_to_usermode`, which goes back to user mode and starts a shell.

## Run it
`./boot.sh` builds `exp.c`, adds it to the file system of the challenge and boots the kernel in QEMU. Run `/exp` in the VM
and press Enter twice. Stay in the root shell: when it exits, the kernel uses the fake tty again and crashes.
