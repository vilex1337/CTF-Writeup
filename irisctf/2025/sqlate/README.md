# sqlate

**IrisCTF, 2025** · pwn · authentication bypass, prefix comparison, null byte

Protections: Partial RELRO, canary, NX, PIE

## Challenge
A paste manager on top of SQLite. Everybody can create, update and read pastes. The admin password is random.
Menu option 7 is not shown: it runs `cat flag`, but only for a user with the root permission.

## Bug
The login compares only as many bytes as the input has (`action_login` in `main.c`):

```c
unsigned long length = strlen(line_buffer);
for (unsigned long i = 0; i < length && i < 512; i++) {
    if (line_buffer[i] != admin_password[i]) {
        printf("Wrong password!\n");
        return;
    }
}
```

After the loop the user becomes `admin`. With a length of 0 nothing is compared.

## Exploit
1. Choose option 5 and send a password that starts with a zero byte. `fgets` stores this byte, and `strlen`
   returns 0. An empty line does not work, because `fgets` keeps the newline and the length is then 1.
2. The login sets all permission flags (`0xFFFFFFFF`), so option 7 is allowed and prints the flag.

## Run it
`python3 solve.py` runs the exploit against the local binary and prints the placeholder from the file `flag`.
