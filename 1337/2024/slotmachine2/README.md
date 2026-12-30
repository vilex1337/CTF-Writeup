# slotmachine2

**1337UP LIVE CTF, 2024** · pwn · stack overflow, variable overwrite

Protections: Partial RELRO, no canary, NX, PIE

## Challenge
A slot machine. The player enters a name, starts with $100 and bets $1 to $100 per spin. The program prints the
flag only if the balance is exactly $1337420 after a spin.

## Bug
The name is read with `gets` into a 20-byte buffer in `main`, and the balance is stored right after it:

```c
char name[20];             // rbp-0x20
int balance = 100;         // rbp-0xc
...
gets(name);                // called in enter_name(name)
```

A long name overwrites the balance. No address is needed, so PIE does not matter.

## Exploit
1. The balance is only checked after a spin, and most spins change it. So the overflow must not write the
   target value itself.
2. 97% of the spins lose the whole bet (`rand() % 1000` is 30 or more). This makes the next change predictable.
3. Send 20 bytes of padding and the number 1337422, which is $2 above the target.
4. Bet $2. The spin almost always loses, the balance becomes exactly $1337420 and the flag is printed.

## Run it
In `challenge/`, run `python3 solve.py local`, then enter `2` as the bet.
