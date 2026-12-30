# oyster

**AlpacaHack Round 10 (Pwn), 2025** · pwn · out-of-bounds write, login bypass

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
A login prompt. The user name must be `root`, and the password is random in every run. After a correct login the
program starts `/bin/sh`.

## Bug
`getstr` removes the newline at the end of the input, but does not handle an empty string:

```c
typedef struct { long err; char password[0x20]; char username[0x20]; } cred_t;
...
fgets(buf, len, stdin);
buf[strlen(buf)-1] = '\0';     // strlen is 0: writes to buf[-1]
```

For the password, `buf[-1]` is the highest byte of `err`.

## Exploit
1. Send the user name `root`. For any other name, `main` sets `err` to -1 after the input.
2. Send a password that starts with a zero byte. `fgets` reads it like any other character, but `strlen`
   returns 0.
3. The write changes `err` from -1 to 0x00ffffffffffffff, a positive number.
4. The password is wrong, but in that case `main` leaves `err` as it is. The final check is only `err < 0`, so
   the shell starts.

## Run it
`python3 solve.py` runs the exploit against the local binary.
