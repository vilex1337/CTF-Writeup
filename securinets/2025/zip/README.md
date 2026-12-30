# zip

**Securinets CTF Quals, 2025** · pwn · stack overflow, partial return address overwrite, ret2win

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
The program reads up to 0x300 bytes, compresses them with run-length encoding and prints the result. It stops
when the input starts with `exit`. `win()` prints the flag, but nothing calls it.

## Bug
Every run of equal bytes becomes two bytes, the value and the count. Input without repeats doubles in size,
but the output buffer on the stack also has only 0x300 bytes, and `compress` does not know its size:

```c
while (count <= 254 && i < len && in[i] == c) { count++; i++; }
out[o]     = c;
out[o + 1] = count;
o += 2;                 // never compared with the size of out
```

## Exploit
1. Send `1212` 99 times. No byte is equal to the next one, so these 396 bytes become 0x318 bytes. The output
   buffer is at `rbp-0x310`, so they end exactly in front of the return address.
2. Add the byte 0xa6 17 times. It is compressed to `a6 11`, which is 0x11a6 in little-endian. The old return
   address is 0x401399, so these two bytes are enough to change it to 0x4011a6.
3. 0x4011a6 is `win` after its first instruction, `push rbp`. This keeps the stack 16-byte aligned for
   `system`.
4. Send `exit`. The loop ends, and `vuln` returns into `win`.

## Run it
`python3 solve.py` runs the exploit against the local binary.
