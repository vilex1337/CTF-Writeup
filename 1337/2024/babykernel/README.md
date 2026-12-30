# babykernel

**1337UP LIVE CTF, 2024** · pwn · Linux kernel, stack leak, stack overflow, ret2usr

Protections: KASLR and stack canary; no SMEP, no SMAP, no KPTI

## Challenge
A QEMU VM runs Linux 5.4.284 and loads `baby.ko`, a character device driver that any user can open as
`/dev/baby`. The player gets a shell as uid 1337 and has to become root to read the flag in `/root`.

## Bug
The read and write handlers use a 0x190-byte buffer on the kernel stack. If the length is larger, they only
log a warning and copy anyway (decompiled, simplified):

```c
size_t baby_write(struct file *f, const char *user, size_t len, loff_t *off) {
  char buf[0x190] = {0};
  if (len > 0x190)
    printk("I see you are trying to hack! Length is too big!\n");  // no return here
  memcpy(buf, user, len);      // baby_read does the opposite: memcpy(user, buf, len)
  return len;
}
```

So `read` leaks the stack after the buffer, and `write` overflows it.

## Exploit
The exploit is `challenge/exp.c`. `solve.py` only uploads the compiled binary to a remote VM.

1. Read 0x210 bytes. Entry 50 (offset 0x190) is the stack canary. Entry 51 is the return address into
   `vfs_read`, 0x1ca727 bytes above the kernel base, so it defeats KASLR.
2. Replace only entry 51 with the address of `shellcode()`, a function of the exploit itself, and write the
   first 52 entries back. The canary is unchanged, so the check passes.
3. `baby_write` returns into `shellcode()`: user-space code running in kernel mode (ret2usr). This works
   because QEMU's default CPU has no SMEP or SMAP, and KPTI is off.
4. `shellcode()` calls `commit_creds(prepare_kernel_cred(0))`, which makes the process root.
5. It ends with `add rsp, 0x30; ret`. `vfs_write` had pushed six registers (0x30 bytes), so this skips them
   and returns into `ksys_write`, as if `vfs_write` had finished. The system call then ends normally, without
   a hand-made `swapgs`/`iretq`, and the exploit starts a root shell in user space.

## Run it
In `challenge/`, run `./run.sh run` (needs QEMU and `cpio`), then run `/exp` in the VM and choose 1, then 2.
If your GCC rejects `exp.c`, `run.sh` packs the prebuilt `fs/exp`. A rebuild needs `-fcf-protection`, because
the exploit jumps to `shellcode + 8`, just past `endbr64; push rbp; mov rbp, rsp`.
