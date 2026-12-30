# echo

**UofTCTF, 2025** · pwn · format string, partial pointer overwrite, GOT overwrite

Protections: Partial RELRO, canary, NX, PIE (glibc 2.39)

## Challenge
The program reads one input, prints it back and exits.

## Bug
`vuln` reads 0x100 bytes into a 1-byte buffer and uses them as the format string:

```c
char buf;                        // directly below the canary
read(0, &buf, 0x100);
printf(&buf);
```

A long input breaks the canary, so `vuln` ends with a call to `__stack_chk_fail`. The exploit uses this call.

## Exploit
1. Argument 17 of `printf` is a stack slot that holds the address of `main`. Overwrite its low two bytes with
   0x4018, the offset of `__stack_chk_fail@GOT`. The result is only correct if bits 12 to 15 of the PIE base
   are 0 (1 in 16). Otherwise the program usually crashes, and the script starts it again.
2. `%4681c%17$hn` writes 0x1249, the offset of `main`, to the low two bytes of that GOT entry. The entry is
   not resolved yet and still points into the binary. From now on the broken canary starts `main` again.
3. The same input prints `%22$p` (PIE base + 0x3df0) and `%33$p` (libc + 0x2a28b).
4. Second input: two `%hn` writes replace the low three bytes of `printf@GOT` with those of `system`.
5. Third input: `/bin/sh`. `printf(&buf)` is now `system("/bin/sh")`.

## Run it
`python3 solve.py` restarts the local binary until it gets a shell, after 16 attempts on average.

The script also checks the leaked base in step 3. `patchelf` added a writable page behind the GOT of
`chall_patched`, so if bits 12 to 15 of the base are 0xf, the write in step 2 lands there and the program does not
crash. The original `chall` does not have this page.
