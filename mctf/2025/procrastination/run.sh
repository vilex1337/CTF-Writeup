#!/bin/sh 

qemu-system-x86_64 \
    -kernel /task/kernel/bzImage \
    -initrd ./initramfs.cpio.gz \
    -append "init=/init console=ttyS0 oops=panic" \
    -nographic \
    -cpu kvm64,+smep,+smap \
    -append "console=ttyS0 kaslr kpti=1 quiet panic=2" \
    -m 512M \
    -no-reboot
