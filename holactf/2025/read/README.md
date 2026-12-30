# read

**HOLACTF, 2025** · pwn · file descriptor leak, procfs, filter bypass

Protections: Full RELRO, no canary, NX, PIE, stripped

## Challenge
A small file tool. Option 1 prints the first 256 bytes of a file, option 2 creates a file. Names that contain
`flag` or `self` are refused. The flag is in `flag.txt`.

## Bug
Option 1 opens the file first and checks the name after that. It never closes the file, even if the name is
refused:

```c
f = open_file(name);               // fopen(name, "r")
if (!is_blocked(name) && f)        // strstr(name, "flag") or strstr(name, "self")
  print_file(f);
```

## Exploit
1. Ask for `./flag.txt`. The answer is "Access denied!", but the process keeps an open descriptor for the
   file.
2. On Linux the open files of a process are listed in `/proc/<pid>/fd/`. `/proc/self` is blocked, so the
   script looks for the PID: it reads `/proc/<n>/maps` for n = 1 to 199 until it finds the name of the binary,
   `chall`.
3. Read `/proc/<pid>/fd/<n>` from n = 3 upwards until one opens. These names pass the filter, and opening one
   of them opens the same file again.

## Run it
The script only tries PIDs below 200, as in a fresh container, so a local run needs its own PID namespace:
`unshare -Urpf --mount-proc python3 solve.py`. It prints the local `flag.txt`.
