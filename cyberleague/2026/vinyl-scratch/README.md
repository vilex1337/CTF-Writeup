# vinyl-scratch

**Cyber League Major, 2026** · pwn · format string, function pointer overwrite

Protections: Full RELRO, canary, NX, PIE

Not solved during the contest. The exploit was tested on a local copy.

## Challenge
A record shop menu with three options: browse the catalog, leave a review, exit. `print_flag()` prints
`/flag`, but nothing calls it.

## Bug
`leave_review` uses the player's text as the format string:

```c
read_n(buf, 0x80);       // fgets
printf("Preview: ");
printf(buf);             // %p reads the stack, %n writes to memory
```

The exit option calls `exit_handler`, a function pointer in `.data`. Full RELRO makes the GOT read-only, but
`.data` stays writable, so this pointer can be replaced.

## Exploit
1. Send `%25$p` as a review. The buffer starts at argument 6, so argument 25 is 0x98 bytes further: the return
   address of `leave_review`. Subtracting 0x1325 gives the PIE base.
2. `exit_handler` holds the address of `normal_exit` (base + 0x1450). `print_flag` is at base + 0x1570, in the
   same 4 KB page, so only the low two bytes have to change. One `%hn` writes exactly two bytes.
3. Send a second review: `%<N>c%8$hn`, padded to 16 bytes, then the address of `exit_handler`. N is the low 16
   bits of `print_flag`. It has to come from the leak, because ASLR also changes bits 12 to 15. The address
   goes last because its zero bytes end the format string.
4. Choose option 3. The program calls `print_flag`.

## Run it
`python3 solve.py` attacks the local `./chall`, `python3 solve.py HOST PORT` a remote copy. The exploit uses
no libc offsets, so it needs no libc or ld file next to it. Without a `/flag` file, `print_flag` prints
`Error: could not open flag file.` before the menu returns.
