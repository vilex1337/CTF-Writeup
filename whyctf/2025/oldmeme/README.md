# oldmeme

**WHY2025 CTF, 2025** · pwn · stack overflow, ret2win

Protections: Full RELRO, no canary, NX, PIE, 32-bit x86

## Challenge
The program prints the address of `print_flag` and asks for a name twice. The first answer must be `what?`.
`print_flag` prints the file `/flag`, but nothing calls it.

## Bug
The buffer size is decimal, but the read size is hexadecimal:

```c
char name[30];
fgets(name, 0x30, stdin);        // 48 instead of 30
```

There is no canary, so the return address can be overwritten.

## Exploit
1. Read the address of `print_flag` from the first line. It changes in every run because of PIE.
2. Answer `what?` to the first question.
3. `name` is at `ebp-0x26`. Send 0x26 zero bytes, 4 bytes for the saved `ebp` and the address of `print_flag`.
   This is 46 bytes, and `fgets` accepts 47.
4. `ask_name` returns into `print_flag`, which prints the flag.

## Run it
`python3 solve.py` runs the exploit against the local binary, which needs a 32-bit libc. `/flag` must exist.
