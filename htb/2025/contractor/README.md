# contractor

**HTB Cyber Apocalypse, 2025** · pwn · stack overflow, partial pointer overwrite, canary bypass

Protections: Full RELRO, canary, NX, PIE

## Challenge
The program asks for a name, a reason, an age and a specialty, prints them and lets the user correct a field.
The function `contract` starts `/bin/sh`, but nothing calls it.

## Bug
The correction menu reads up to 256 bytes into the last field of the struct, which has 16 bytes:

```c
for (i = 0; i <= 0xff; i++) {
  read(0, &c, 1);
  if (c == '\n') break;
  s->specialty[i] = c;            // char specialty[16]; s is a local pointer to the struct
}
```

## Exploit
1. Fill every field completely. The specialty then has no terminating zero, so the program also prints the
   value behind it, the address of `__libc_csu_init` (offset 0x1b50). `contract` is at offset 0x1343.
2. Overflow the specialty. After 0x20 bytes the input reaches the pointer `s` itself, and the loop loads `s`
   again for every byte. So changing `s` moves the rest of the input to another place.
3. Overwrite only the lowest byte of `s` with 0x78. If it was 0x60 before, everything after it lands 0x18
   bytes further: on the saved rbp and the return address. The canary in between is never touched.
4. The struct is aligned to 16 bytes, so this byte has 16 possible values, and one attempt in 16 works. The
   script reconnects until it gets a shell.

## Run it
`python3 solve.py` restarts the local binary until it gets a shell. This takes 16 attempts on average.
