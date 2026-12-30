# array

**idekCTF, 2025** · pwn · negative array index, GOT overwrite

Protections: Partial RELRO, canary, NX, no PIE

## Challenge
In an endless loop the program asks for an index and a value, and stores the value in a global array of ten
64-bit numbers. `win` starts a shell, but nothing calls it.

## Bug
The index is signed, and only the upper limit is checked:

```c
ssize_t i = get_value();
if (i >= MAX_LEN) { ... exit(1); }     // MAX_LEN is 10
...
array[i] = get_value();
```

`get_value` accepts only digits, so a minus sign is refused. But it returns a `size_t`, and a number of 2^63
or more becomes negative when it is stored in `ssize_t`.

## Exploit
1. `array` is at 0x4040c0 and the GOT entry of `printf` is at 0x404038. That is 0x88 bytes, or 17 elements,
   below the array, so `array[-17]` is this entry. With Partial RELRO it is writable.
2. Enter 18446744073709551599 (2^64 - 17) as the index and the address of `win` as the value.
3. The loop starts again with `printf("Index: ")`, which now calls `win`.

## Run it
`python3 solve.py` runs the exploit against the local binary.
