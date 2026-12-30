# commaclub

**Hack The Vote, 2024** · pwn · one-byte overflow, function pointer overwrite

Protections: Full RELRO, canary, NX, PIE

## Challenge
A vote counter for two candidates, with an extra entry named "Total". Closing the vote runs `system("/bin/sh")`,
but it asks for a password, and the password is 16 random bytes.

## Bug
Every entry is a 64-byte struct. The program writes the votes as text into `vote_str`, then calls `print`:

```c
char vote_str[16];                // offset 40
void (*print)(struct entry *);    // offset 56
...
print_int_with_commas(e->vote_str, 15, e->votes);
e->print(e);
```

The number is padded to 15 characters, but the commas are not counted. With two commas (1,000,000 or more) the
text needs 17 bytes, so the last digit overwrites the lowest byte of `print`.

## Exploit
1. Add 584053 votes to the first candidate three times. One input is limited to 584057, but the sum is only
   checked when the candidate is shown.
2. View the totals. "Total" comes first, and its text is `1,752,159`. The last digit `9` is the byte 0x39, so
   `print` changes from `vote_printer_selector` (0x1400) to `change_password_to` (0x1439). Only the lowest byte
   changes, so PIE does not matter.
3. `print` is called with the entry itself, which starts with its name, so the password is now `Total`.
4. Close the vote with this password.

## Run it
`python3 solve.py` runs the exploit against the local binary.
