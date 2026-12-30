# slotmachine1

**1337UP LIVE CTF, 2024** · misc · predictable random numbers

Protections: Full RELRO, canary, NX, PIE

## Challenge
A slot machine. The player starts with $100 and bets $1 to $100 per spin. A balance above $133742 prints the
flag. 70% of the spins lose the whole bet, and the program stops after 180 seconds.

## Bug
The random numbers are seeded with the current time in seconds:

```c
srand(time(0));
...
r = rand() % 100;          // decides the result of the spin
```

A program that calls `srand` with the same second gets the same numbers, so every spin is known in advance.

## Exploit
1. Load glibc in Python with `ctypes`, start the program and call `srand` with the same time.
2. Compute the result of each spin with `rand() % 100`: 0 pays 100 times the bet, 1 to 9 pay 5 times, 10 to 14
   pay 3 times, 15 to 19 pay 2 times, 20 to 29 give the bet back, and 30 to 99 lose it.
3. Bet $1 when the spin will lose. Otherwise bet $100, or the whole balance if it is lower.
4. Stop when the computed balance is above $133742, and send all bets at once. This takes far less than
   180 seconds.

## Run it
`python3 solve.py local` runs the exploit against the local binary.
