# backdoored_kernel

**Cyber Jawara International, 2024** · pwn · Linux kernel, /dev/mem, physical memory

Protections: KASLR, SMEP, SMAP, KPTI (Linux 6.11.5)

## Challenge
A Linux 6.11.5 kernel with a small patch, a shell as user 1000, and `/flag` that only root can read. The group of the user
has read and write access to `/dev/mem`.

## Bug
`backdoor.patch` removes the permission check from `open_port()` in `drivers/char/mem.c`, the function that opens
`/dev/mem`:

```diff
-	if (!capable(CAP_SYS_RAWIO))
-		return -EPERM;
```

The kernel is also built without `CONFIG_STRICT_DEVMEM`, so `/dev/mem` gives access to all RAM and not only to device
memory.

## Exploit
1. Open `/dev/mem` and map physical memory from address 0. The mapping is 256 MB, the VM has 64 MB.
2. The root file system was unpacked into RAM at boot, so the content of `/flag` is in memory, and a file always starts at
   the beginning of a page.
3. Go through the memory page by page and look for `CJ{`. `strstr` stops at the first zero byte, which keeps the search
   fast.

The file permissions never matter, because the exploit does not open the file. KASLR does not matter either: it moves the
kernel, but the search covers all of RAM.

## Run it
`./boot.sh` builds `exp.c`, adds it to the file system of the challenge and boots the kernel in QEMU. Run `/exp` in the VM.
