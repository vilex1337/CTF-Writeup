# holyrice

**ApoorvCTF, 2025** · reversing · static analysis, substitution cipher

Protections: Partial RELRO, canary, NX, PIE, stripped

## Challenge
`rice-cooker` reads a password, changes it in four steps and compares the result with a fixed string. The right
password is the flag.

## Analysis
The steps, in this order:

1. Each character of the alphabet `0-9a-z_{}` (39 characters) is replaced by the one 7 places further, and the
   end wraps around to the start. All other characters stay the same.
2. After the characters at index 0, 3, 6 and so on, one symbol is inserted: `"!@#$%^&*()"[i % 10]`.
3. The string is reversed.
4. The last function copies every byte to itself, so it changes nothing.

There is no key and no hash, so every step can be undone from the fixed string alone.

## Solution
`solve.py` undoes the steps in the opposite order. It reverses the fixed string, skips the inserted symbols and shifts
every other character back by 7.

The symbols must be skipped by their position, not by their value. The password itself contains one `#` and one `!`,
which step 1 leaves unchanged, so removing all symbols gives a password that the program rejects.

## Run it
`python3 solve.py` prints the flag and sends it to the program, which accepts it.
