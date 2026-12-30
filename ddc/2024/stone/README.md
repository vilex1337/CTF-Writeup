# stone

**DDC Quarter-final, 2024** · pwn · format string, global variable overwrite

Protections: Partial RELRO, no canary, no NX (executable stack), no PIE

## Challenge
The program asks for the name of a stone and prints it. It starts a shell if the global `SECRET_KEY` is
0xdeadbeef, but the variable starts as 0xcccccccc and nothing changes it.

## Bug
The name is used as a format string:

```c
scanf("%s", stone);
printf("Inspecting the stone ***");
printf(stone);                     // format string
...
if (SECRET_KEY == 0xdeadbeef)
    win();
```

## Exploit
There is no PIE, so `SECRET_KEY` is always at 0x404038. The payload writes the value as two 2-byte halves with
`%hn`. The smaller half comes first, because the number of printed characters can only grow.

1. `%48879c%10$hn` prints 0xbeef characters and writes this count to the address in argument 10.
2. `%8126c%11$hn` raises the count to 0xdead and writes it to the address in argument 11.
3. Padding fills the text up to 32 bytes. Then come the two addresses, 0x404038 and 0x40403a. The buffer
   starts at argument 6, so they are arguments 10 and 11. They must be at the end, because `printf` stops at
   the first zero byte.

## Run it
`python3 solve.py` runs the exploit against the local binary.
