# speedpwn

**SekaiCTF, 2024** · pwn · uninitialized variable, out-of-bounds write, fake FILE, GOT overwrite

Protections: Partial RELRO, canary, NX, no PIE (glibc 2.39)

## Challenge
A number game against a bot: the number with more set bits wins. "Fight" plays against a random number and
stores the result as one bit in `game_history`. "Simulate" compares two numbers from the user. "Reseed" reads
a seed for `srand` from `/dev/urandom`.

## Bug
`simulate` ignores the result of `scanf`, and `fight_bot` does not limit the number of games:

```c
scanf("%llu%*c", &bot_num);     // for "+", the local variable bot_num stays uninitialized

// game_history is a single 8-byte variable
*(&game_history + number_of_games / 64) |= 1ULL << (number_of_games % 64);     // after a win
*(&game_history + number_of_games / 64) &= ~(1ULL << (number_of_games % 64));  // after a loss
```

## Exploit
1. In "simulate", send `+` as the bot number. `bot_num` then holds an old value from the stack, a return
   address inside libc. The winner shows how it compares to the second number.
2. A binary search finds how many of its bits are set. If both numbers have the same count, the lowest bit
   that differs decides, so 48 more questions with this count give the bits one by one, starting with the
   lowest. This gives the libc base.
3. 2^64 - 1 always wins and 0 always loses, so each fight writes one chosen bit. About 2000 fights build a
   fake `FILE` behind the global variables and make the pointer `seed_generator` point to it.
4. The fake `FILE` uses file descriptor 0, and its buffer starts at 0x404018, the GOT entry of `printf`.
   "Reseed" calls `fread` on it, which reads 0x78 bytes of input to this address and overwrites the rest of
   the GOT.
5. The entry of `srand` is now `system`. `fread` also copies the first 8 bytes of the input to `seed`:
   0x404028, the address of `/bin/sh` in the same input. So `srand(seed)` starts a shell.

## Run it
`python3 solve.py` runs the exploit against the local binary.
