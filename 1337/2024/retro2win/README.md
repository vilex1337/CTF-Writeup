# retro2win

**1337UP LIVE CTF, 2024** · pwn · stack overflow, ret2win

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
A small text game. The function `cheat_mode(a, b)` prints the flag, but nothing calls it. It also checks its
arguments: `a` must be `0x2323232323232323` and `b` must be `0x4242424242424242`.

## Bug
The menu has a hidden option, 1337, which reads a cheat code with `gets`:

```c
char buf[16];
puts("Enter your cheatcode:");
gets(buf);                 // no length limit
```

There is no canary, so the return address, 0x18 bytes after the start of `buf`, can be overwritten.

## Exploit
1. Choose option 1337.
2. Return to `0x40076a`, not to the start of `cheat_mode`. This is the first instruction after the two
   comparisons, so the arguments do not matter and no gadgets are needed to set `rdi` and `rsi`.
3. The code there uses `rbp` for its local variables, and the overflow also replaces the saved `rbp`. So set it
   to `0x602500`, a writable address in the same page as `.bss`.

The payload is `p64(0x602500) * 3 + p64(0x40076a)`: 16 bytes for `buf`, the saved `rbp`, the return address.
The program prints the flag and then crashes, because the fake stack frame has no return address.

## Run it
In `challenge/`, `python3 solve.py local` runs the exploit against the local binary.
