# first

**ApoorvCTF, 2025** · pwn · stack overflow, ret2win

Protections: Partial RELRO, no canary, NX, no PIE, 32-bit x86

## Challenge
The program asks for a coffee order and prints it back. The function `brew_coffee` prints `flag.txt`, but nothing
calls it.

## Bug
`order_coffee` reads the order with `gets`, which has no length limit:

```c
char s[40];     // ebp-0x28
gets(s);
```

The saved `ebp` is at offset 0x28 and the return address at offset 0x2c.

## Exploit
1. Send the pair 0x804a800, 0x8048577 80 times. Offset 0x28 is a multiple of 8, so the first value lands in the
   saved `ebp` and the second one in the return address.
2. 0x8048577 is inside `brew_coffee`, just after the code that sets up the stack frame. The function therefore
   runs with the `ebp` from the payload.
3. `brew_coffee` keeps its file pointer and its text buffer below `ebp`, so `ebp` must point to writable memory.
   0x804a800 is in the same page as `.bss`.

## Run it
`python3 solve.py` runs the exploit against the local binary and prints the local `flag.txt`. The program crashes
after that.
