# got

**PwnMe CTF Quals, 2025** · pwn · negative array index, GOT overwrite

Protections: Partial RELRO, canary, NX, no PIE

## Challenge
The program shows four names from Game of Thrones, asks which one is misspelled, and reads the correct
spelling into the global array `PNJs`. `shell()` runs `system("/bin/sh")`, but nothing calls it.

## Bug
The index is a signed `int`, and only the upper limit is checked. A negative index writes in front of the
array:

```c
int idx = 0;
scanf("%d", &idx);
if (idx > 4)
    _exit(0);
...
read(0, &PNJs[idx], 0x20);        // 0x20 bytes per entry
puts("Thanks for the help, ...");
```

## Exploit
`PNJs` is at 0x404080. The GOT is in front of it, at a fixed address (no PIE) and writable (partial RELRO).

1. Choose index -4. The write starts at 0x404080 - 4 * 0x20 = 0x404000, the GOT entry of `_exit`. The next
   entry, at 0x404008, belongs to `puts`.
2. Send the address of `shell` twice. These are only 16 bytes, so the entry of `system` at 0x404018 stays
   intact. `shell` needs it.
3. The next call is `puts("Thanks for the help, ...")`, and it now runs `shell()`.

## Run it
`python3 solve.py` runs the exploit against the local binary.
