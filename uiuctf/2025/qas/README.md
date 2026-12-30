# qas

**UIUCTF, 2025** · pwn · scanf type mismatch, struct field overwrite

Protections: Partial RELRO, canary, NX, no PIE, static

## Challenge
The program asks for a number, hashes it with some "entropy" bytes and prints the flag if the result is 0x555.

## Bug
`val` has 2 bytes, but `scanf("%d")` writes 4. The upper half of the number lands in `padding`, and
`quantum_hash` uses `padding` in its last step:

```c
int_small val;                   // in struct INPUT_QUANTUM, int_small is short
quantum_byte padding[2];         // the next field
...
scanf("%d", (int*)&qdata.input.val);
...
hash |= 0xeee;                   // end of quantum_hash()
hash ^= input.padding[0] << 8 | input.padding[1];
```

## Exploit
1. With `padding` = 0 the check can never pass, because `hash |= 0xeee` sets bits that are 0 in 0x555.
2. The entropy bytes come from a fixed seed (0x42), so a number has the same hash in every run. For `val` = 0
   it is 0x9ffe before the last step.
3. 0x9ffe ^ 0x555 = 0x9aab, so `padding` must be 0x9a, 0xab. In little-endian order this is the number
   0xab9a0000 (2878996480). It does not fit in a signed int, but glibc stores the low 32 bits.

## Run it
`python3 solve.py` runs the exploit against the local binary.
