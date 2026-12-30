#!/bin/bash

chroot /target /socat tcp-listen:1337,fork,reuseaddr exec:"/qemu /bin/su ctf -c \\'cd /ctf && /qemu -q 1234 ./chal\\'",stderr
