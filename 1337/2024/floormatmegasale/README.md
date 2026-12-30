# floormatmegasale

**1337UP LIVE CTF, 2024** · pwn · format string, variable overwrite

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
A shop asks for a floor mat (1 to 6) and a shipping address, then prints the address back. Mat 6 calls
`employee_access()`, which prints the flag only if the global variable `employee` is not zero. No code in the
program ever sets it.

## Bug
The address is used as the format string of `printf`:

```c
fgets(format, 256, stdin);
...
printf(format);
if (choice == 6)
  employee_access();     // reads `employee` after the printf
```

`%n` writes the number of characters printed so far to an address taken from the arguments. The input buffer is
on the stack, so an address placed in the input can be used as an argument.

## Exploit
1. Choose mat 6, so `employee_access()` runs right after the `printf`.
2. Send 11 letters, then `%12$n`, then the address of `employee` (`0x40408c`, fixed because there is no PIE).
3. The buffer starts at argument 10. The letters and `%12$n` take exactly 16 bytes, so the address is
   argument 12.
4. `%12$n` writes 11 to `employee`. Any value except 0 passes the check, and the program prints the flag.

## Run it
In `challenge/`, `python3 solve.py local` runs the exploit against the local binary.
