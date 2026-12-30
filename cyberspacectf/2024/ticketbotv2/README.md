# ticketbotv2

**CyberSpace CTF, 2024** · pwn · out-of-bounds write, format string, canary leak, one_gadget

Protections: Full RELRO, canary, NX, PIE (glibc 2.31)

## Challenge
A ticket service with three options: new ticket, view the current ticket, and a service login. The login asks
for a random admin password and opens a menu that can change it.

## Bug
`tickets` has five entries of 32 bytes, but the program also allows index 5. That entry lies on top of the
next two globals, `seed` and `password`. The function that changes the password has two more bugs:

```c
char nptr[4];
scanf("%s", nptr);         // no length limit: stack overflow
v2 = atoi(nptr);
printf(nptr);              // format string
```

## Exploit
1. Fill tickets 0 to 4, then send `aaaa\x01\x01\x01` as ticket 5. The first four bytes go to `seed`, and the
   rest sets `password` to 0x010101 = 65793.
2. Log in with 65793 and send `%7$p` as the new password. This prints the canary. The new password is never
   saved, so the same login works again.
3. Repeat with `%1$p`. The first argument is still the value that `puts` left in `rsi`, a pointer into the
   `stdout` structure at libc + 0x1ed723.
4. Repeat with the overflow: 8 bytes, the canary, 8 bytes for the saved rbp, a
   `pop r12; pop r13; pop r15; ret` gadget with three zeros, and the one_gadget at libc + 0xe3afe. The
   one_gadget calls `execve("/bin/sh", r15, r12)`, so both registers must be 0.

## Run it
`python3 solve.py` runs the exploit against `chal_patched`. `scanf("%s")` stops at whitespace, so a run fails
if the canary or a libc address contains such a byte: 93 of 120 local runs worked.
