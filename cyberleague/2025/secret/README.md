# secret

**Cyber League, 2025** · reversing · Zig, brute force, time-based check, bit reversal

Protections: Partial RELRO, NX, no PIE, static, no canary in the program's own code

## Challenge
A static Zig program asks how many candies are in a jar and prints the flag (a placeholder in this binary) if
the number is right. The right number depends on the current second.

## Analysis
The program reads a decimal number and reverses its bits, so `0b1101` becomes `0b1011`. Then it checks the
result (`value`) against the clock:

```c
table[10] = {0x0d, 0x03, 0x41, 0x19, 0x3a, 0x25, 0x0f, 0x79, 0x22, 0x28};
t = unix_time % 60 + 1;
acc = 0;
for (i = 0; i < 10; i++)
    acc ^= table[i] ^ (value % (t + i));
return acc == 0;
```

## Solution
1. Compute `t` from the local clock.
2. Try the odd values below 2000 and take the first one that passes the check. Even values are impossible: the
   highest bit of the input is 1, and after the reversal it is the lowest bit.
3. Reverse its bits and send the result as a decimal number. The program reverses it back.

## Run it
`python3 solve.py` solves the local binary. It waits until second 23 of the minute if needed, because before that no
number passes: the constants XOR to 0x35, so one remainder must be 32 or more, and the divisors are too small for that.
