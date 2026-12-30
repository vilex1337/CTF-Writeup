# shellcrunch

**PatriotCTF, 2024** · pwn · shellcode, byte filter, two-stage shellcode

Protections: Partial RELRO, no canary, NX, PIE, stripped

## Challenge
The program reads up to 0xa0 bytes into a page that is readable, writable and executable, and runs them. Before
that, it checks the bytes and then changes some of them.

## Bug
Running the input is the purpose of the program. The work is to get past the two steps before it:

- The filter rejects zero bytes and the characters `;`, `/`, `b`, `i`, `n`, `s` and `h`. This blocks a plain
  `/bin/sh` and also `;` = 0x3b, the number of the `execve` system call.
- The second step changes the code:

```c
for (i = 0; i < len - 1; i += 4)
    buf[i] ^= buf[i + 1];
for (j = 2; j < len; j += 12)
    if (j + 3 < len)
        memset(buf + j, 0xf4, 4);       // four hlt instructions
```

## Exploit
1. The first stage only calls `read(0, rsi, 0x90)`. This is possible without any of the forbidden bytes.
2. The bytes at offsets 2, 14 and 26 (four each) become `hlt`. The code has filler there and jumps over it.
3. XOR is its own inverse. The script applies the first loop before sending, and the program undoes it.
4. `rsi` points to offset 0x1e, inside the running code. The second stage goes there: 9 bytes of padding, then
   `execve("/bin/sh", 0, 0)` at offset 0x27, right after the `syscall`. No filter checks this input.

## Run it
`python3 solve.py` runs the exploit against the local binary.
