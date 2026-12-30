# thegoose

**L3akCTF, 2025** · pwn · missing string terminator, format string, stack overflow, shellcode

Protections: Partial RELRO, no canary, no NX (executable stack), PIE (glibc 2.39)

## Challenge
The program asks for a name and then for a number of honks, a random value from 10 to 100. A correct guess
leads to `highscore()`, which asks for a name again and for a message.

## Bug
`username` holds 64 bytes, and `scanf("%64s")` writes 64 characters plus a NUL byte. That NUL byte lands in
the next variable, `nhonks`, which is set afterwards. The name then has no terminator. `highscore()` has two
more bugs:

```c
strcpy(format, "wow %s you're so good. what message ...");
scanf("%31s", name);
sprintf(s, format, name);
printf(s);                   // the name is part of the format string
read(0, buf, 0x400);         // buf has 128 bytes
```

## Exploit
1. Send 64 characters as the name. The program prints the name and, right after it, the byte in `nhonks`. Send
   that number as the guess.
2. Send `||%p` as the second name. `%p` prints `rsi`, where `sprintf` left a pointer into the local array
   `format`. With this libc it is always 0x126 bytes after `buf`, so it gives the address of `buf`.
3. Send the message: NOPs, `execve("/bin/sh")` shellcode and zero bytes up to 0x170 bytes, 8 bytes for the
   saved `rbp`, and the address of `buf` as the return address.
4. The stack is executable, so the shellcode runs when `highscore()` returns.

## Run it
`python3 solve.py` runs the exploit against the local binary.
