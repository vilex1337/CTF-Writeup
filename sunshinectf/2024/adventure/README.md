# adventure

**SunshineCTF, 2024** · pwn · out-of-bounds write, libc leak, ret2libc

Protections: Full RELRO, no canary, NX, PIE (glibc 2.39)

## Challenge
A Battleship game. Both boards are 16x16 bytes on the stack of `main`. In every turn the player enters a row,
a column and a missile, which can be any character.

## Bug
The program detects a shot outside the board, but stores the missile there anyway. It even prints the old
byte:

```c
if (on_board(row, col)) {
    ...
} else {
    printf("<<< Fired outside board, corrupting %p from %02x to %02x!",
           &board[16 * row + col], board[16 * row + col], missile);
    board[16 * row + col] = missile;
}
```

## Exploit
1. The enemy board is at `rbp-0x210`, so row 0x21, column 8 is the return address of `main`. Shoot at its six
   low bytes and collect the old values. The address is libc+0x2a1ca, which gives the libc base.
2. Shoot again from the same position, one byte per turn, to write a chain: `pop rdi; ret`, the address of
   `/bin/sh`, `ret` and `system`.
3. `main` only returns when a variable at `rbp-4` is not zero. This is row 0x20, column 12. One more shot
   there ends the game, and `main` returns into the chain.

## Run it
`python3 solve.py` runs the exploit against the local binary. The missile is read with `scanf(" %c")`, which
skips whitespace. A run fails if an address in the chain contains such a byte: 185 of 200 local runs worked.
