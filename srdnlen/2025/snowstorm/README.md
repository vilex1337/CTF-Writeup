# snowstorm

**Srdnlen CTF Quals, 2025** · pwn · strtol base 0, stack overflow, stack pivot, ROP

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
The program opens `flag.txt` and copies it to `/dev/null` with `sendfile`. Then it asks for a message length
of at most 40 and reads the message into a 40-byte stack buffer.

## Bug
The length is checked as text, with rules for decimal digits, but converted with `strtol(buf, NULL, 0)`. With
base 0, `strtol` also accepts hexadecimal.

`0x40` passes: it ends in `40`, and the check of the other two characters only rejects the digits 1 to 9. The
program reads 64 bytes. This is enough for two file descriptors, the saved rbp and the return address, but not
for a longer chain.

## Exploit
The exploit only uses code of the program, so no libc address is needed.

1. Set rbp to 0x404a00 and return to 0x4015b8, the part of `pwnme` that asks for a length and a message. The
   buffer is relative to rbp, so the second message goes to 0x4049d0 in the writable data page. The descriptor
   variables are overwritten too, so the program closes `/dev/null` (4) but not the flag file (3).
2. The second message holds two fake stack frames, and `leave; ret` moves the stack to them. The first one
   enters `check_open` at 0x4012c9, behind the code that stores the arguments, so the path comes from the
   message. It opens `./flag.txt` again, because the first `sendfile` has already read the file to its end.
   The new descriptor is 4. The second frame asks for another message.
3. The third message returns to 0x40134c in `print_flag`, with a frame that contains the descriptors 1 and 4:
   `sendfile(1, 4, NULL, 0x100)` writes the flag to stdout.

## Run it
`python3 solve.py` runs the exploit against the local binary and prints the flag.
