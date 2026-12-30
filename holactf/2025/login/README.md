# login

**HOLACTF, 2025** · pwn · canary brute force, stack overflow, stack pivot, one_gadget

Protections: Partial RELRO, canary, NX, no PIE, stripped (glibc 2.35)

## Challenge
A menu with "Login", "Change password" and "Exit". Changing the password only works after a login.

## Bug
- The password is the stack canary with its first byte changed from 0x00 to 0xff.
- The password check accepts every prefix, because it stops at the first zero byte of either string:

```c
while (*input && *password)
  if (*input++ != *password++) return 0;
return 1;
```

- "Change password" reads with `gets` into a 56-byte buffer. It exits if `strlen` is above 16, but `strlen`
  stops at a zero byte and `gets` does not.

## Exploit
1. Log in with `ff` and one guessed byte, then add the next byte, and so on. "Login successfully!" confirms
   each guess, so the seven unknown bytes of the canary take at most 255 tries each.
2. "Change password" with 16 letters, zero bytes up to offset 0x38, the canary, saved rbp = 0x404110 and
   return address 0x4013df. "Exit" makes `main` return there.
3. 0x4013df is in `main`, right after the password was copied to rbp-0x50. With the new rbp this is 0x4040c0,
   the `stderr` pointer in .bss. The program now uses it as the password, so step 1 leaks a libc address.
4. Overflow again and return to the one_gadget at libc + 0xebd43. It needs rax = 0, which is what `main`
   returns, and a zero at rbp-0x70, so rbp is set to 0x404800, an unused place in the same page.

## Run it
`python3 solve.py` runs the exploit against the local binary. 369 of 400 local runs worked. It fails when the
canary or a libc address contains a zero or newline byte.
