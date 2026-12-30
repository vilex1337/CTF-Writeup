# wannaplaygame

**L4ugh CTF, 2024** · pwn · negative array index, call through the GOT, memory leak

Protections: Full RELRO, canary, NX, no PIE

## Challenge
A guessing game. The menu choice selects a function from the table `conv`, and the guess is its argument.
Choice 2, `hard()`, starts a shell if the guess is equal to an 8-byte passcode from `/dev/random`.

## Bug
The choice is used as an index without a check:

```c
choice = read_int();
guess = read_int();
((void (*)(long))conv[choice - 1])(guess);
```

A negative choice calls any function pointer that is stored before `conv`, with an argument that the player
controls.

## Exploit
1. `conv` is at 0x404010 and the GOT entry of `puts` at 0x403f60, which is 22 entries earlier. Choice -21
   therefore calls `puts`.
2. Send 0x404060 as the guess, the address of `passcode`. There is no PIE, so this address is fixed. `puts`
   prints the 8 random bytes.
3. Choose 2 and send the passcode as a signed decimal number, because the program reads it with `atol`. `hard()`
   starts `/bin/sh`.

## Run it
`python3 solve.py` runs the exploit against the local binary. In rare runs the passcode contains a zero byte, where
`puts` stops, and the exploit fails.
