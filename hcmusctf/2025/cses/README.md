# cses

**HCMUS-CTF, 2025** · pwn · global buffer overflow, out-of-bounds read, brute force

Protections: Full RELRO, canary, NX, PIE

## Challenge
The program shuffles the numbers 1 to 100 into `arr` and asks for the exact order. A question is a string of 100
characters, `0` or `1`, and the answer is `query[arr[0] - 1]`, `query[arr[1] - 1]` and so on. There are only
six questions, which give six bits per position, but it takes seven to tell 100 numbers apart.

## Bug
`query` has room for 100 characters and a zero byte, but `fgets` accepts more:

```c
char query[101];                       // arr starts 0x80 bytes after query
fgets(query, 184, stdin);
if (strlen(query) != 100) exit(1);
...
for (j = 0; j < 100; j++)
  out[j] = query[arr[j] - 1];          // arr[j] is used as an index without a check
```

## Exploit
1. Send 100 `0` characters, zero bytes up to offset 0x80, then 14 integers. `strlen` still returns 100, and the
   integers replace `arr[0]` to `arr[13]`.
2. Choose these integers so that `query[arr[j] - 1]` is the low byte of a later number in `arr`. All numbers are
   below 256, so one byte is enough. Each question leaks 14 numbers, six questions leak `arr[14]` to `arr[97]`.
3. The first 14 answers are known too: they are the integers from the last question (465, 469, ... 517).
4. Only `arr[98]` and `arr[99]` are left, and 16 numbers were not seen. The script guesses one of the 16 * 15 =
   240 ordered pairs, and starts a new process when it is wrong.

## Run it
`python3 solve.py` makes about one attempt per second, so it takes four minutes on average. 3 of 14 local runs
finished within 60 seconds.
