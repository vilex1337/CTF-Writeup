# echo

**BKISC CTF, 2026** · pwn · format string, link_map overwrite, fini_array

Protections: Full RELRO, canary, NX, PIE, stripped (glibc 2.35)

## Challenge
The program reads one message of up to 16 bytes, checks it with a filter, prints it with `printf` and exits. So
there is only one format string per run.

## Bug
The message is the format string. The filter rejects `*` and the letters `aAbBdeEfFgGiopsuxX`, so `%p` and `%s`
are not possible, but `%c` and `%hn` are. The binary also has two hidden functions in `.init_array`, which run
before `main` in this order:
```c
void init_1140(void) { if (armed) system("/bin/sh"); /* setbuf calls */ }
void init_1190(void) { armed = 1; }
```
If `init_1140` runs a second time, it starts a shell.

## Exploit
1. The 36th argument of `printf` is a pointer to the loader's `link_map` structure for the program. Its first
   field, `l_addr`, is the PIE base.
2. At exit, the loader calls the function whose address is stored at `l_addr + 0x3d88` (`.fini_array`). The entry
   for `init_1140` is at 0x3d78, so `l_addr` has to become 0x10 smaller.
3. `%1$12272c%36$hn` writes 0x2ff0 to the low 2 bytes of `l_addr`. This is the right value if the base ends in
   0x3000, which is true for 1 in 16 runs on average.

## Run it
`python3 solve.py` restarts the local binary until it gets a shell. This takes 16 attempts on average.
