# babyrop

**smileyCTF, 2025** · pwn · stack overflow, stack pivot, ROP, function pointer overwrite

Protections: Full RELRO, no canary, NX, no PIE (glibc 2.39)

## Challenge
`main` reads a line into a 32-byte stack buffer and prints it with `print(s)`. `print` is a global function
pointer to `puts`. The binary has no `pop rdi` gadget.

## Bug
The program has its own `gets`, which reads up to 0x2bc bytes into any buffer:

```c
int n = read(0, buf, 0x2bc);      // buf is char s[32] in main
if (n > 0)
    buf[n - 1] = 0;
```

## Exploit
`main` passes `rbp-0x20` to `gets` (code at 0x401205) and to `print` (0x401211). Control over the saved rbp is
therefore enough to read to, or print from, any address.

1. Overflow with rbp = 0x404040 and return to 0x401205. The second input goes to 0x404020, behind the globals
   `print` and `stdout`, and `leave; ret` moves the stack there.
2. The second input sets rbp to 0x404038 and returns to 0x401211. This prints the pointer `stdout` at
   0x404018, a libc address. 64 `ret` gadgets come first: they move the stack up, because `puts` needs space
   below it.
3. The third input goes to 0x404800. During this read the stack is so close to the globals that the return
   address of `read` overwrites `print` at 0x404010. The next `print(s)` jumps back into the end of `gets`,
   and its `leave; ret` uses the new frame at 0x404820.
4. This frame reads the fourth input to 0x404000: `/bin/sh`, and the address of `system` for `print`. The next
   `print(s)` is `system("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary. It pauses three times, press Enter each time.

82 of 100 local runs worked. The others had a zero byte in the leaked libc address, where `puts` stops. On a normal
disk this happens in 1 of 8 runs: libc is aligned to 2 MB there, so the third byte of the address has only eight
possible values, and one of them is 0.
