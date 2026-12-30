# tictac

**UTCTF, 2025** · pwn · stack overflow, local variable overwrite

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
Tic-tac-toe against a CPU player with fixed replies. If `player_won` is set at the end and the CPU did not win,
`get_flag` starts `/bin/sh`. No code ever sets `player_won`, so the best normal result is a tie.

## Bug
Every answer is read with `gets` into a 2-byte buffer. The first one:

```c
char choice[2];       // rbp-0x45
int board[9];         // rbp-0x40
int player_won = 0;   // rbp-0x8
int cpu_won = 0;      // rbp-0x4
printf("Choose x or o: ");
gets(choice);
```

`main` always ends with `exit`, so a new return address would never be used. The target is a local variable.

## Exploit
1. Send `x`, 0x3c zero bytes and a 4-byte value that is not zero. The zeros keep the board empty, and the value
   lands in `player_won`.
2. Play the moves `x`, `2`, `4`, `5`. The CPU starts in field 1, answers with 3, 7, 6 and 8, and completes no
   line, so `cpu_won` stays 0.
3. The first move is not a digit. Its index `'x' - '1'` = 71 is never checked, so the program marks an int far
   behind the board and no field.
4. The program prints "Player wins" and starts the shell.

## Run it
`python3 solve.py` runs the exploit against the local binary.
