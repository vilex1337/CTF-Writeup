# chained

**DDC Quals, 2024** · pwn · format string, canary leak, stack overflow, ret2win

Protections: Partial RELRO, canary, NX, PIE

## Challenge
The program asks for process logs, intrusion details and "suspected binary operations". `delve_operations()`
starts a shell, but nothing calls it.

## Bug
There are two bugs, in two functions that run one after the other:

```c
scanf("%s", process_logs);
...
printf(process_logs);              // probe_forum: format string

char binary_operations[400];
gets(binary_operations);           // analyze_binary: stack overflow
```

## Exploit
1. Send `|%35$p|%37$p|` as the process logs. Argument 35 is the canary. Argument 37 is the return address into
   `main`, which is base + 0x1465.
2. Answer `malicious_binary` to the second question. With any other text the program exits.
3. Send 0x198 bytes of padding, the canary, 8 bytes for the saved rbp, and the address of `delve_operations`.
   The canary has the same value in every function, so the check passes.

## Run it
`python3 solve.py` runs the exploit against the local binary. `gets` stops at a newline, so a run fails if the
canary or an address contains the byte 0x0a: 74 of 80 local runs worked.
