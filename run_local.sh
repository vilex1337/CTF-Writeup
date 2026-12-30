#!/bin/sh
# Runs one exploit from a RAM disk.   ./run_local.sh <folder> [command]      default command: python3 solve.py
#
# Since Linux 5.18, a library of 2 MB or more starts at a 2 MB boundary when it is on ext4 or xfs (on btrfs since a
# later version). This changes the distance between libc and the memory next to it. Contest servers usually run in
# containers, where this does not happen, so exploits that use such a distance fail in a normal folder. A tmpfs
# without huge pages still has the old layout. unshare makes the mount possible without root.
[ -d "$1" ] || { echo "usage: $0 <folder> [command]"; exit 1; }
dir=$(realpath "$1"); shift
[ $# -gt 0 ] || set -- python3 solve.py
ns=-Urm; [ "$(id -u)" = 0 ] && ns=-m
unshare $ns true || { echo "This needs user namespaces. Ubuntu 24.04 blocks them for normal users: run it as root there."; exit 1; }
exec unshare $ns sh -c '
    mount -t tmpfs -o huge=never tmpfs /mnt && cp -r "$0"/. /mnt && cd /mnt && exec "$@"
' "$dir" "$@"
