# sudoku

**CSCV Quals, 2025** · pwn · saved rbp overwrite, out-of-bounds write, stack pivot, shellcode

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
A Sudoku game that asks for a name and then for `row col number` until the board is full. A seccomp filter
kills the process on `execve`, `fork`, `clone`, `ptrace` and the socket calls.

## Bug
The name reaches 7 bytes of the saved `rbp`, and the coordinates are not checked against the board size:

```c
read(0, buf, 0x27);                  // buf is at rbp-0x20
...
if (canEdit(--row, --col) && isValid(row, col, num))   // unsigned char, up to 255
  BOARD[9 * row + col] = num;
```

## Exploit
1. Name: 0x20 bytes, then 0x404198 as saved `rbp`. When the game ends, `leave; ret` in `main` moves the stack
   there and takes the return address from 0x4041a0.
2. Row 10, column 0x70 + i is the address 0x4041a0 + i, behind the board. Write the return address 0x4041a8
   and a small `read` shellcode there. The data segment is mapped RWX, so the shellcode can run.
3. `isValid` refuses a number that is already in its column. Here the column check runs over `ORIGINAL`, an
   array of 0 and 1, so all five 0x01 bytes of the shellcode are refused and stay 0. The script plans for
   this: it asks for address 0x4140bd, which pwntools encodes as `mov esi, 0x01010101; xor esi, 0x014041bc`.
   Without the 0x01 bytes the result is 0x4041bc, the last byte of the `syscall` instruction.
4. Write 255 to all empty cells. `isValid` compares signed board bytes with an unsigned number, so 255 never
   matches. The board is then full, the game returns and the shellcode reads the second stage.
5. The second stage is one filler byte, then `open("/flag")` and `sendfile` to stdout. The filter allows both.

## Run it
`python3 solve.py` runs the exploit against the local binary. Press Enter at the pause. `/flag` must exist.
