# pwn3

**PTITCTF, 2024** · pwn · format string, GOT overwrite, stack overflow, one_gadget

Protections: Partial RELRO, canary, NX, no PIE (glibc 2.31)

## Challenge
The program asks for a name, prints it, prints a list of places with `puts` and exits.

## Bug
`func03` uses the name as a format string. The read itself stays inside the buffer:

```c
char name[72];              // in main, rbp - 0x50
func02(name, 64);           // fgets(name, 64, stdin)
func03(name);               // printf("Hello "); printf(name); ... puts(...)
```

## Exploit
1. Build a loop. The first name writes two GOT entries with `%lln`: `puts` becomes 0x4012bb, a
   `call __stack_chk_fail` in `init`, and `__stack_chk_fail` becomes `main+54`, where `main` starts to read the
   name. The first `puts` in `func03` now asks for a new name. The extra `call` is needed: it keeps the stack
   aligned to 16 bytes.
2. The loop also creates a stack overflow. `main+54` now runs with the `rbp` of `func03`, so `rbp - 0x50` is
   inside the frame of `func02`: 8 bytes before its canary and 0x18 bytes before its return address. The limit of
   `fgets` is still 64 bytes.
3. Send `%9$llx` to print the canary.
4. Overflow `func02` with the correct canary and return to `main+5`, after `push rbp`, again for the alignment.
   `main` saves its argument `rsi` on the stack. `rsi` still contains a pointer from `fgets` into the `stdin`
   structure of libc, and `%18$llx` prints it.
5. Overflow `func02` again and return to a one_gadget (libc + 0xe3b01).

## Run it
`python3 solve.py` runs the exploit against the local binary. 184 of 200 local runs worked. The others had a
newline byte in the canary or in an address, and `fgets` stops there.
