# commaclubrevenge

**Hack The Vote, 2024** · pwn · one-byte overflow, function pointer overwrite

Protections: Full RELRO, canary, NX, PIE

## Challenge
The same vote counter as [commaclub](../commaclub): closing the vote runs `system("/bin/sh")` but needs a random
16-byte password. One input can now add up to 783926 votes, and no password byte can be zero any more. In
`commaclub`, a password that starts with a zero byte (1 run in 256) can be matched with a single zero byte.

## Bug
The overflow is still there. The votes are written as text into a field directly before a function pointer:

```c
char vote_str[16];                // offset 40
void (*print)(struct entry *);    // offset 56
...
print_int_with_commas(e->vote_str, 15, e->votes);     // pads to 15, but does not count the commas
e->print(e);
```

A number of 1,000,000 or more needs 17 bytes, so its last digit overwrites the lowest byte of `print`.

## Exploit
`vote_printer_selector` (0x1400) and `change_password_to` (0x1439) have not moved, so the script for `commaclub`
works without changes:

1. Add 584053 votes to the first candidate three times and view the totals. The text for "Total" is `1,752,159`.
2. The last digit `9` is the byte 0x39, so `print` now points to `change_password_to`. It is called with the
   entry, which starts with its name, so the password becomes `Total`.
3. Close the vote with this password.

## Run it
`python3 solve.py` runs the exploit against the local binary.
