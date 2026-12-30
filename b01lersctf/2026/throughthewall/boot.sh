#!/bin/sh
# Builds exp.c, adds it to the initramfs of the challenge and boots the kernel. Run /exp inside.
# If /exp stops with "Illegal instruction", the static libraries of your system need a newer CPU than the emulated one.
# musl works: CC="musl-gcc -idirafter /usr/include -D_LINUX_PRCTL_H" ./boot.sh
set -e
cd "$(dirname "$0")"
${CC:-gcc} -static -fcf-protection -fpermissive -w -o exp exp.c
echo exp | cpio -o -H newc --owner=0:0 | gzip > exp.cpio.gz
cat initramfs.cpio.gz exp.cpio.gz > test.cpio.gz    # the kernel accepts several archives in a row
exec qemu-system-x86_64 -kernel bzImage -initrd test.cpio.gz -nographic -monitor /dev/null -no-reboot \
    -m 256M -smp 2 -cpu qemu64,+smep,+smap \
    -append "console=ttyS0 loglevel=3 oops=panic panic=-1 pti=on kaslr"
