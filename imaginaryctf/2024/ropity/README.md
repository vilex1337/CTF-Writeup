# ropity

**ImaginaryCTF, 2024** · pwn · stack overflow, stack pivot, GOT overwrite

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
A very small binary. `main` makes one `fgets` call and returns. An unused function, `printfile(path)`, opens a
file and sends it to stdout with raw syscalls. The goal is to call it on the flag file.

## Bug
`fgets` reads up to 255 bytes into an 8-byte buffer, so one line sets the saved rbp and the return address:

```c
char s[8];               // at rbp-8
fgets(s, 256, stdin);
```

## Exploit
There is no `pop rdi` gadget to pass the path. The useful address is `main+12`, which runs
`fgets(rbp-8, 256, stdin)`: whoever controls the saved rbp chooses where the next line is written. `main` ends
with `leave; ret`, so the stack moves to that place too, and every line has to carry the next saved rbp and
return address.

1. First line: set rbp to 0x404108 and return to `main+12`. The second line is then written at 0x404100, in
   the writable page after `.bss`.
2. Second line: store the string `./flag.txt` at 0x404118, set rbp to the GOT entry of `fgets` plus 8, and
   return to `main+12` again.
3. Third line: this one lands on the GOT. Replace `fgets` with `printfile`, set rbp to 8 bytes after the start
   of the string, and return to `main+12` a last time.
4. `main+12` loads rdi with `rbp-8`, the address of `./flag.txt`, and calls `fgets`, which is now `printfile`.

## Run it
`python3 solve.py run` prints the local `flag.txt`.

Use glibc 2.35 (Ubuntu 22.04). `printfile` never sets r10, the length argument of `sendfile`, so the length is
whatever libc left there. With glibc 2.35 it is large enough to print the flag. With glibc 2.44 it is 0, and
nothing is printed.
