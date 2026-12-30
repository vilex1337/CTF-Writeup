# greenhouse-monitor

**Cyber League Major, 2026** · pwn · stack overflow, canary leak, ROP

Protections: Full RELRO, canary, NX, PIE

Not solved during the contest. The exploit was tested on a local copy.

## Challenge
A sensor console with a six-option menu. At startup `setup()` copies the flag into the global buffer `flag`,
from the `FLAG` environment variable or from `/flag`. No shell is needed, printing that buffer is enough.

## Bug
Three menu options are enough to get past the canary and PIE:

```c
read(0, buf, 0x80);                     // 1. Set sensor name: the canary is 72 bytes after buf
write(1, s, 0x50);                      // 3. View sensor log: bytes 72 to 79 are the canary
printf("Firmware base: %p\n", main);    // 6. Firmware version: an address inside the binary
```

Option 1 is the stack overflow. Options 3 and 6 leak the two values it needs, and neither of them crashes the
program.

## Exploit
1. Option 6 prints the address of `main`. Subtracting 0x1793 gives the PIE base.
2. Option 3 prints 80 bytes. The last 8 are the canary, which is the same in every function of the process.
3. Option 1 sends 72 bytes of padding, the canary, 8 bytes for the saved `rbp`, and then a ROP chain:
   `pop rdi; ret`, the address of `flag`, `ret`, `puts@plt`. The two gadgets are small functions in the
   binary, `gadget_pop_rdi` and `gadget_ret`. The single `ret` keeps the stack 16-byte aligned for `puts`.
4. The function returns into the chain and `puts` prints the flag. The read leaves room for only five 8-byte
   values from the return address on, and this chain needs four.

## Run it
`python3 solve.py` attacks the local `./chall`, `python3 solve.py HOST PORT` a remote copy. The exploit uses
no libc offsets, so it needs no libc or ld file next to it. The local run sets `FLAG=local-test` and prints that value.
