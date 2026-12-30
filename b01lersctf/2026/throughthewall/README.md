# throughthewall

**b01lers CTF, 2026** · pwn · Linux kernel, heap out-of-bounds, pipe buffers, page cache overwrite

Protections: KASLR, SMEP, SMAP, KPTI (Linux 5.15.167)

## Challenge
`firewall.ko` adds `/dev/firewall`, writable for every user. Its ioctls add, delete, edit and show firewall rules. Each
rule is a 0x400-byte `kmalloc` object.

## Bug
Edit and show take an offset and a size, and only check the sum of the two:

```c
if (req.offset + req.size <= 0x400)
    memcpy(rule + req.offset, req.data, req.size);
```

An offset of -0x400 with a size of 0x400 gives 0, so the check passes. This reads and writes the whole object that lies in
front of the rule.

## Exploit
1. Open `/etc/passwd` read-only and `splice` one byte of it (offset 4, the `:` after `root`) into a pipe. Do this for 100
   pipes and add one rule in the middle. The buffer array of a pipe is 640 bytes, so it comes from the same `kmalloc-1k`
   cache as the rule, and one of the arrays ends up in front of it.
2. Show the rule with offset -0x400. This returns the `struct pipe_buffer` of that pipe: page, offset 4, length 1, and
   `flags` = 0.
3. Set `PIPE_BUF_FLAG_CAN_MERGE` (0x10) in `flags` and write the rest back unchanged. No address is needed, so KASLR does
   not matter.
4. Write to all pipes. For the changed pipe the kernel now appends to the existing page, and that page is the page cache
   of `/etc/passwd`. The line of root becomes `root::0:0:root:/root:/bin/sh`: no password.
5. `su root`.

This is the idea behind Dirty Pipe (CVE-2022-0847). There the kernel forgot to clear the flag, here the bug in the module
sets it.

## Run it
`./boot.sh` builds `exp.c`, adds it to the file system of the challenge and boots the kernel in QEMU. Run `/exp` in the VM.
