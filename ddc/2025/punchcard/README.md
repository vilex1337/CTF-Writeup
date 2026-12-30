# punchcard

**DDC, 2025** · pwn · stack overflow, saved rbp overwrite, stack pivot

Protections: Partial RELRO, no canary, no NX (executable stack), no PIE, stripped

## Challenge
The program converts data to punch card columns in JSON, and back. The input `create|IBM SYSTEM 360|<data>`
makes one column from every four hex digits. An unused function at 0x402242 prints the file `flag`.

## Bug
The JSON is copied to a stack buffer of the caller. The limit of the copy is the length of the JSON itself:

```c
// out: char[3004] in the caller, at rbp-0xbd0
len = strlen(json);
strncpy(out, json, len);
out[len] = 0;
```

The input is limited to 0x400 bytes, but four of them become up to 34 characters of JSON.

## Exploit
JSON text is no use as a return address, so the exploit uses the zero byte that is written after it:

1. The payload produces exactly 0xbd0 characters of JSON. The zero byte then lands on the lowest byte of the
   saved rbp. The return address does not change.
2. Back in `main`, rbp is up to 0xf0 bytes too low, which is usually inside the raw input. `main` ends with
   `leave; ret`, so it takes its return address from there.
3. The input has 75 copies of 0x402242 in that area. They add nothing to the JSON: each group of four bytes
   there starts with a zero byte or `@`, so its value is 0, and empty columns are left out.

## Run it
`python3 solve.py` runs the exploit against the local binary and prints the local file `flag`. The binary needs
`libcjson.so.1`. The stack address is random and the copies fit 4 of the 16 possible values of that rbp byte, so the
script starts the program again until it works.
