# yapping

**AKASEC CTF, 2024** · pwn · stack overflow, loop counter overwrite, frame pointer control

Protections: No RELRO, no canary, NX, no PIE (static binary, no libc)

## Challenge
The program prints a greeting, reads input in `vuln` and prints a banner. `win` prints `flag.txt`, but only if
the global string `user` at 0x404000 is `admin`. It starts as `guest`.

## Bug
`vuln` reads 8 bytes at a time into a stack buffer at `rbp-0x70`. The loop counter is on the stack too, at
`rbp-0x4`:

```c
for (i = 0; i <= 104; i += 8)
    read_(0, &buf[i], 8);
read_(0, &buf[i], 8);
```

The read at `i` = 104 covers `rbp-0x8` to `rbp-0x1`, so its last 4 bytes overwrite `i`. If `i` is left alone,
the final read only reaches the saved `rbp`. If `i` is set to 0x70, the loop adds 8 and stops, and the final
read writes the return address.

## Exploit
The exploit runs `vuln` three times. It returns to `vuln + 4`, which skips `push rbp; mov rbp, rsp`, so the
next run uses whatever `rbp` was popped. `vuln` ends with `add rsp, 0x70; pop rbp; ret`, so `rsp` does not
follow `rbp`.
1. First run: set `i` = 0x70 and write `vuln + 4` over the return address.
2. Second run: `rbp` is the one of `main`, so the buffer overlaps the stack slots that are popped next. Write
   `rbp` = 0x404070, return address = `vuln + 4`, a filler for the `rbp` after that, and `win`.
3. The upper half of the `win` slot is `i` itself. The script writes 0x6400401160, so `i` becomes 100, the
   loop stops at 108, and the final read clears `i`. The slot is then exactly 0x401160.
4. Third run: `rbp-0x70` is 0x404000, so the input goes to `user`. Send `admin\0` and let the loop finish.
   `vuln` returns to `win`, which prints the flag.

A short `read` also moves `i` by 8, so each message needs its own `read`. This is why the script sleeps
between them.

Flag: `AKASEC{y4pp1n6_15_50m371m35_u53full_9b9b3d9}`

## Run it
`python3 solve.py` attacks the local binary and takes about 35 seconds, `python3 solve.py <host> <port>`
attacks a remote one.
