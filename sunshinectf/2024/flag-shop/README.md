# flag-shop

**SunshineCTF, 2024** · pwn · stack overflow, format string

Protections: No RELRO, no canary, NX, PIE

## Challenge
The user creates an account with a username and pronouns, and then gets a menu. The admin panel reads the flag
into a heap buffer and prints the username, but only if `is_admin` is set. Usernames with special characters,
such as `%` and `$`, are rejected.

## Bug
The menu choice is read without a length limit into two bytes that are directly in front of the account data:

```c
char choice[2];                                                       // rbp-0x22
struct { char pronouns[8]; char username[16]; int is_admin; } user;   // rbp-0x20
scanf("%s", choice);
```

The admin panel uses the username as a format string: `printf(user->username)`.

## Exploit
One menu input is enough: 50 times `1`, then `|%9$s`.

1. The first character is `1`, so the menu opens the admin panel.
2. The rest overflows into the account. `is_admin` is no longer zero, and the username has new content. The
   filter does not see it, because it only runs when the account is created.
3. The username has no zero byte at its end any more, so `printf` reads on until it reaches `%9$s`.
4. The 9th argument is on the stack: the local variable of `load_panel` that points to the flag. `%s` prints
   it.

The input also overwrites the return address of `main`. That does not matter, because the admin panel ends
with `exit(0)`.

## Run it
`python3 solve.py` runs the exploit against the local binary and prints the flag.
