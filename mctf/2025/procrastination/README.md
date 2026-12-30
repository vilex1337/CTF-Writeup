# procrastination

**MCTF International, 2025** · pwn · Linux kernel, custom heap, double free, modprobe_path

Protections: KASLR, SMEP, SMAP, KPTI (Linux 6.17)

## Challenge
`/dev/procrastinator` stores up to 16 notes. They are not on the normal kernel heap: the module has its own small
allocator (`procrastinator/heap.c`) inside one 0x40000-byte block. Every note is an entry (length, name pointer) and a
name.

## Bug
1. The free command does not clear the pointer in `entries[]`. A note can be freed twice, and read and edited after that.
2. The allocator picks a free list with `size % 0x10`. All sizes are multiples of 0x10, so the result is always 0: chunks
   of every size are in one list. The list has no checks.

## Exploit
The state of the module survives a crash of the exploit, so it runs in two parts.

1. **Leak.** Free note 0 twice, so that the list is a loop, and set the next pointer in its name to 0xdeadbeef. Two notes
   later the allocator reads from this address and the kernel prints a crash report. Only the process dies, because
   `oops=panic` is not set. In the report, `R09` still holds a kernel address, always 0x1d0c868 above the base.
2. **Repair the list.** In the second run, free note 1 twice and allocate until the counter of the list is 0. The next
   notes come from unused memory, one after the other.
3. **Write.** Free notes 1 and 2 and read the heap address from the name of note 2. Point its next pointer to a fake chunk
   inside the name, whose own next pointer is `modprobe_path`. After two more notes, the name of note 1 is
   `modprobe_path`, with a length of 16.
4. Write the path of a helper script. Only 16 bytes are copied, so `/home/ctf/chmodflag.sh` becomes `/home/ctf/chmodf`, and
   the script needs that name.
5. **Trigger.** Running a file with an unknown format does not start `modprobe` any more since Linux 6.14. Opening a socket
   of an unknown family still does: `trigger.c`.

## Run it
`./boot.sh` builds `exp.c` and `trigger.c`, adds them to the file system of the challenge and boots the kernel in QEMU. In
the VM:

```
cp /exp /home/ctf; cd /home/ctf
printf '#!/bin/sh\nchmod 666 /flag.txt\n' > chmodf; chmod +x chmodf
./exp          # type 1. It crashes on purpose: copy the value of R09
./exp          # type 2, then the value of R09, then press Enter
/trigger; cat /flag.txt
```
