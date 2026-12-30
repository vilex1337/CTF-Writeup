# cliche

**DownUnderCTF, 2025** · pwn · stack overflow, login bypass

Protections: Full RELRO, no canary, NX, PIE

## Challenge
The login of an email server with two hard-coded accounts, `admin` and `guest`. The admin login opens a shell,
but the program exits as soon as `admin` is entered as the username.

## Bug
The username is checked before the password is read, and the password is read with `gets`, which has no limit:

```c
char password[32];                                      // rbp-0x50
char username[32];                                      // rbp-0x30, right after password
...
if (strcmp(username, "admin") == 0) { ... exit(0); }
gets(password);                                         // can overwrite username after the check
```

`checksec` reports no canary. `main` does store one, but every path ends in `exit`, so it is never checked.

## Exploit
1. Log in as `guest`, which passes the check.
2. As the password, send the admin password from the source (five regional indicator symbols, 20 bytes in
   UTF-8), zero bytes up to byte 32, and then `admin` with a zero byte. `gets` only stops at a newline, so it
   stores the zero bytes too.
3. The program now compares `username` and `password` with its account list. Both strings end at their first
   zero byte, so the admin account matches and the program runs `system("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary.
