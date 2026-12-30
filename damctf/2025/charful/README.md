# charful

**DamCTF, 2025** · pwn · negative array index, `char` signedness, integer truncation, ARM

Protections: Partial RELRO, canary, NX, no PIE, static, ARM

## Challenge
A 32-bit ARM TODO list. Entries are printed, completed and edited by index. `main` reads `flag.txt` into the
global `flag`, which is stored before the `todos` array in memory.

## Bug
The Makefile puts `-fsigned-char` in `CFLAGS`, but the rule for `todos.c` uses `$(CFLAG)`, a typo. So
`todos.c` gets the ARM default, where `char` is unsigned, while `main.c` uses a signed `char`.

```c
void print_todo(char i) {              // todos.c: i is unsigned
    if (i < 0 || i >= next) {          // the compiler removes "i < 0"
        printf("Invalid TODO\n");
        return;
    }
    printf("// TODO: %s%s\n", todos[i].name, todos[i].completed ? " (done!)" : "");
}
```

`main.c` passes the index sign-extended to 32 bits, and `print_todo` uses that register as it is. A negative
index is smaller than `next`, so it passes the check that is left.

## Exploit
1. Choose "Print a TODO" and send 8589934527, which is 0x1ffffffbf. `read_unsigned` rejects negative numbers,
   but it tests the 64-bit value and then returns only the low 32 bits: 0xffffffbf, or -65.
2. An entry has 56 bytes, so `todos[-65]` is at 0x640a0 - 65 * 56 = 0x63268. This is `flag` + 0x30, so the
   program prints the end of that string, which contains the flag.

## Run it
`python3 solve.py` runs the exploit against the local binary. It is an ARM binary, so x86 needs `qemu-user`.
