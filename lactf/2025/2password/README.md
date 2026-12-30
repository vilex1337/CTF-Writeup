# 2password

**LA CTF, 2025** · pwn · format string, stack leak

Protections: Partial RELRO, no canary, NX, PIE

## Challenge
The program asks for a username and two passwords. The second password must be equal to the flag, which the
program reads from `flag.txt` into a stack buffer before it checks anything.

## Bug
After a wrong login, the username is printed as a format string:

```c
char flag[42];
readline(flag, sizeof flag, flag_file);
...
printf("Incorrect password for user ");
printf(username);
```

## Exploit
1. `flag` is at the top of the stack when `printf` is called. The first six integer arguments of a call are
   passed in registers and the format string is one of them, so `%6$p` prints the first 8 bytes of `flag`.
   `%7$p` and `%8$p` print the next 16 bytes.
2. Start the program three times, with one of these usernames each time and any wrong passwords.
3. Decode each hexadecimal number and reverse its bytes, because x86-64 is little-endian. The three parts are
   the flag.

## Run it
`python3 solve.py` runs the exploit against the local binary. It prints the flag and then waits; press Enter
to quit.
