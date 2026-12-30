#!/bin/sh
# Builds exp.c and trigger.c, adds them to the initramfs of the challenge and boots the kernel. See README.md.
# If /exp stops with "Illegal instruction", the static libraries of your system need a newer CPU than the emulated one.
# musl works: CC="musl-gcc -idirafter /usr/include -D_LINUX_PRCTL_H" ./boot.sh
set -e
cd "$(dirname "$0")"
for f in exp trigger; do ${CC:-gcc} -static -fcf-protection -fpermissive -w -o $f $f.c; done
printf 'exp\ntrigger\n' | cpio -o -H newc --owner=0:0 | gzip > exp.cpio.gz
cat initramfs.cpio.gz exp.cpio.gz > test.cpio.gz    # the kernel accepts several archives in a row
exec qemu-system-x86_64 -kernel bzImage -initrd test.cpio.gz -nographic -monitor /dev/null -no-reboot \
    -m 512M -cpu kvm64,+smep,+smap \
    -append "console=ttyS0 kaslr kpti=1 quiet panic=2"
