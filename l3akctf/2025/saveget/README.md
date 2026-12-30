# saveget

**L3akCTF, 2025** · pwn · stack overflow, UTF-8 length bypass, ret2win

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
`chall` reads a line with `gets`, reverses it and prints it. `win()` calls `system("/bin/sh")`, but nothing
calls `win()`. The player talks to `wrapper.py`, which rejects long input and passes the rest to `chall`.

## Bug
`gets` has no limit, and the saved `rbp` is 0x110 bytes after the start of the buffer. 255 bytes would not
reach it, but the wrapper counts characters and then sends bytes:

```python
MAX_LEN = 0xff
payload = input(...)
if len(payload) > MAX_LEN:                        # characters
    sys.exit(1)
proc.stdin.write(payload.encode() + b'\n')        # UTF-8 bytes
```

## Exploit
1. Start with two NUL bytes. `strlen` then returns 0, so the program does not reverse the payload.
2. Add the letter `ô` 135 times. It is one character but two bytes in UTF-8, so the filler is 0x110 bytes long
   and counts as 137 characters.
3. Add a value for the saved `rbp`, the address of a `ret` to keep the stack aligned for `system`, and
   `win + 4`, just after its `endbr64`. All these bytes are ASCII, so UTF-8 does not change them.
4. The payload has 161 characters and 296 bytes. It passes the check, and `main` returns into `win`.

## Run it
`python3 solve.py` runs the exploit against the local binary, through `wrapper.py`.
