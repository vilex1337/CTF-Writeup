# flipper

**HKCERT CTF, 2024** · pwn · Linux kernel, arbitrary bit flip, modprobe_path

Protections: SMEP, SMAP, KPTI, no KASLR (Linux 6.10.10)

## Challenge
`flipper_hero.ko` adds `/dev/flipper_hero`, writable for every user. It has one ioctl, 0x13370001, which takes an address
and a bit number.

## Bug
The address comes from the user and is never checked, so any user can flip bits anywhere in kernel memory:

```c
struct { u64 addr; int bit; } req;
*(u64 *)(req.addr + 8 * (req.bit / 8)) ^= 1 << (req.bit & 7);
```

## Exploit
1. There is no KASLR, so `modprobe_path` is always at 0xffffffff82dd4940.
2. XOR `/sbin/modprobe` with `/home/ctf/exp` and flip every bit that is different, one ioctl per bit.
3. Run a file that starts with `ff ff ff ff`. The kernel knows no format for it and starts the program in `modprobe_path`
   as root. This is now the exploit itself.
4. The exploit has two roles. When it runs as root, it only does `chmod 777 /root/flag.txt`.

## Run it
`./boot.sh` builds `exp.c`, adds it to the file system of the challenge and boots the kernel in QEMU. In the VM:

```
cp /exp /home/ctf/exp; /home/ctf/exp; cat /root/flag.txt
```
