# overflow

**DDC Quals, 2024** · pwn · stack overflow, ret2win

Protections: Partial RELRO, no canary, no NX (executable stack), no PIE

## Challenge
The program asks for a name and prints a greeting. `win()` starts a shell, but nothing calls it.

## Bug
`gets` has no length limit:

```c
char name[400];
puts("Enter your name:");
gets(name);
printf("Hello: %s\n", name);
```

## Exploit
There is no canary and no PIE, so no leak is needed.

1. Send 0x190 bytes to fill `name`.
2. Add 8 bytes for the saved rbp. The value does not matter, because `win` sets up its own frame.
3. Add 0x4011b9, the address of `win`, in place of the return address. `greet` returns into `win`.

## Run it
`python3 solve.py` runs the exploit against the local binary.
