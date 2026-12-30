# postfix

**HKCERT CTF, 2024** · pwn · stack underflow, GOT overwrite without a leak

Protections: Partial RELRO, canary, NX, PIE (glibc 2.35)

## Challenge
A calculator for postfix expressions such as `9 6 - 11 *`. It reads one line and keeps the numbers on its own
stack, a global array of 64-bit values.

## Bug
`pop` does not check whether the stack is empty:

```c
long pop(void) {
  return *--stack_top;        // stack_top starts at the first slot of the array
}
```

An operator takes two values and puts one back. On an empty stack, each operator moves `stack_top` one slot
further below the array and writes its result there.

## Exploit
1. Below the array are the `stderr`, `stdin` and `stdout` pointers, then `stack_top` itself, then the GOT. Walk
   down with operators: `+` with a 0 on top leaves the slot below unchanged, `*` with a 0 clears it.
2. When the walk reaches `stack_top`, the slot above it must be 0. `+` then reads the pointer from its own
   slot and writes the same value back, so the walk continues.
3. The program parses numbers with `strtoll`, so after the first number its GOT entry holds a libc address. Get
   39056 into the slot above this entry and add it with `+`. This is the distance from `strtoll` to `system`
   in this libc (0x9890), so no address has to be leaked.
4. The line ends with `0x ; /bin/sh`. The parser sees `0x` and calls `strtoll` on this text, which is now
   `system("0x ; /bin/sh")`. The shell does not know the command `0x`, then it starts `/bin/sh`.

## Run it
`python3 solve.py` gives a shell with the local `chal_patched`.
