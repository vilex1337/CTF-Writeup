# AwaitFlag

**Cyber League, 2025** · pwn · wrong return pointer, null byte input, `strcmp` bypass

Protections: Full RELRO, no canary, NX, PIE

## Challenge
The program creates a random 20-character password, asks for "the magic word", and prints the flag if the
input is equal to the password.

## Bug
`rand_str` moves the pointer while it writes the string and then returns the same pointer:

```c
char *out = malloc(size);
while (size--)
    *out++ = charset[index];       // index comes from rand()
*out = 0;
return out;                        // the end of the string, not the start
```

The caller gets a pointer to the terminating zero, so `password` is always the empty string.

There is a second bug, which the script does not need. `fgets(s, 32, stdin)` writes up to 32 bytes into the
28-byte buffer `s`, and the next variable is the `int` that says whether the password was correct.

## Exploit
1. Send a zero byte and a newline. `strcmp` stops at the zero byte and sees two empty strings, so they are
   equal. An empty line is not enough, because `fgets` keeps the newline in the buffer.
2. The program prints the flag.

## Run it
`python3 solve.py` runs the exploit against the local binary.
