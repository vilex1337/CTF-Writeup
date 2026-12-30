# cpp_calculator

**DeadSec CTF, 2024** · pwn · division by zero, integer overflow, stack overflow, ret2win

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
A calculator with a float menu and an integer menu. All numbers must be between 0 and 10. The hidden option
1337 reads a note into a 0x400-byte stack buffer and uses the last result as the size. `win()` starts a shell,
but nothing calls it.

## Bug
The float menu accepts 0 as the divisor and converts the result to `int`:

```c
result = a / b;                // 0 / 0 is NaN
size = (int)result;            // on x86, NaN becomes 0x80000000
if (size < 0)
    size--;                    // wraps around to 0x7fffffff
```

Option 1337 then calls `read(0, buf, size)`.

## Exploit
1. Choose 1 and enter 0 and 0. The size is now 0x7fffffff.
2. Choose 1337 and send 0x408 bytes of padding (the buffer and the saved rbp), the address of a `ret` gadget,
   and the address of `win`. The extra `ret` keeps the stack aligned to 16 bytes, which `system` needs.

## Run it
`python3 solve.py` runs the exploit against the local binary. 67 of 80 local runs worked. The stack address is
random, and `read` returns `EFAULT` when the buffer address plus the size is past the end of user memory.
