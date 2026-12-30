# strange_rop

**HKCERT CTF, 2025** · pwn · negative array index, return address overwrite, ROP

Protections: Partial RELRO, canary, NX, no PIE

## Challenge
The program prints ten easy additions and then reads answers. An answer is a question number and a result, which
is stored in a local array. If all ten are right it calls `win`, but this only runs a command that does not
exist.

## Bug
The question number is checked against 9, but not against 0:

```c
scanf("%d", &id);
if (id > 9)
  exit(114514);
scanf("%lld", &result[id]);        // id can be negative
```

## Exploit
`result` starts 0x10 bytes above `rsp`. A `call` pushes its return address right below `rsp`, so `result[-3]` is
the return address of the `scanf` that is writing to it. The canary is on the other side of the array and is
not touched.

1. `result[-1]` = 0x4012e0, the `call system` inside `win`.
2. `result[-2]` = 0x404078, the string `/bin/sh` in the data section.
3. `result[-3]` = 0x4012f1, `pop rdi; ret`. This has to be the last write: `scanf` returns into the gadget,
   which loads `/bin/sh` into `rdi` and continues at `call system`.

## Run it
`python3 solve.py` gives a shell with the local `pwn`.
