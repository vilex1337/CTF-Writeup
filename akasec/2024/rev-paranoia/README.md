# rev-paranoia

**AKASEC CTF, 2024** · reversing · weak PRNG seed, XOR stream

Protections: Partial RELRO, no canary, NX, PIE

## Challenge
The program prints a list of numbers and exits. The published binary contains only a placeholder,
`this aint the flag`. During the contest, the same program ran on a server with the real flag.

## Analysis
`main` encrypts the flag one character at a time and prints every result as a decimal number:

```c
srand(time(0));
for (i = 0; i < 18; i++)                // 18 = length of the placeholder
    printf("%i ", flag[i] ^ (rand() % 256));
```

The seed is the current time in seconds. Anyone who connects knows it, so the output of `rand()` is not
secret. `rand() % 256` is the low byte of each value.

## Solution
1. Connect and call `srand(time(0))` in the same second. The script uses `ctypes` to call the `rand` of glibc,
   because the generator must be the same as in the target.
2. XOR every number with the low byte of the next `rand()`. This gives the text back. The server sent 36
   numbers.

Flag: `akasec{n0t_t00_m4ny_br41nc3lls_l3ft}`

## Run it
`python3 solve.py` prints the placeholder from the local binary, `python3 solve.py <host> <port>` decodes the
output of a remote one. If the second changes between the two `time(0)` calls, the result is garbage, so run
it again.
