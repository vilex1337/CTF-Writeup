# pwn1

**PTITCTF, 2024** · pwn · global buffer overflow, function pointer overwrite

Protections: Full RELRO, canary, NX, no PIE

## Challenge
The program sets the global `a` to 1 and the global function pointer `ptr_func` to `hello`, then asks for a name.
It calls `ptr_func` only if `a` is 0xdeadbeef. A function `win` runs `system("/bin/sh")`, but nothing calls it.

## Bug
`read` accepts more bytes than the buffer has, and the two other globals come right after it:

```c
char buffer[0x88];              // 0x404060
int a;                          // 0x4040e8
void (*ptr_func)(void);         // 0x4040f0

read(0, buffer, 0x200);
if (a == 0xdeadbeef)
    ptr_func();
```

## Exploit
1. Send 0x88 bytes of padding to reach `a`.
2. Add 0xdeadbeef as a 64-bit number. The low half goes to `a`, the high half fills the four unused bytes before
   `ptr_func`.
3. Add 0x40130c, the address of `win`. It is fixed because the binary has no PIE.

The canary does not help here: the overflow is in `.bss`, not on the stack.

## Run it
`python3 solve.py` runs the exploit against the local binary.
