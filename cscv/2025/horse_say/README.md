# horse_say

**CSCV Quals, 2025** · pwn · format string, GOT overwrite

Protections: Partial RELRO, canary, NX, no PIE (glibc 2.39)

## Challenge
The program reads one line, prints it in a speech bubble above an ASCII animal and exits.

## Bug
The line is used as the format string:

```c
fgets(s, 1024, stdin);
...
printf(s);
...
exit(0);
```

## Exploit
1. First line: `%143$p` prints the return address of `main`, which is libc + 0x2a1ca. Two `%hhn` writes in the
   same line set the low two bytes of `exit@GOT` to 0x12d9. The entry is not resolved yet and still points
   into the binary, so two bytes are enough to turn it into `main` (0x4012d9).
2. The `exit(0)` at the end now starts `main` again, so there is a second and a third line.
3. Second line: `strlen` was already called, so `strlen@GOT` holds a libc address. Three `%hhn` writes replace
   its low three bytes with those of `system`.
4. Third line: `/bin/sh`. The program calls `strlen(s)`, which is now `system("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary. 100 of 100 local runs worked. If libc is not
aligned to 2 MiB, `strlen` and `system` can differ in more than the low three bytes, and step 3 fails. On a
tmpfs without huge pages, 94 of 100 runs worked.
