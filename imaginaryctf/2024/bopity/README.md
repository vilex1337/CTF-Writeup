# bopity

**ImaginaryCTF, 2024** · pwn · stack pivot, SROP, GOT overwrite

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
The same binary as [ropity](../ropity/README.md), but the goal is a shell, so calling `printfile` is not
enough. `main` makes one `fgets` call and returns.

## Bug
`fgets` reads up to 255 bytes into an 8-byte buffer, so one line sets the saved rbp and the return address:

```c
char s[8];               // at rbp-8
fgets(s, 256, stdin);
```

## Exploit
`printfile` contains a `syscall` instruction, but there is no `pop` gadget for rax, rdi, rsi or rdx. A
sigreturn frame can set all of them, and it only needs rax = 15 (`rt_sigreturn`). The trick is that `main` can
set rax itself: `main+12` runs `lea rax, [rbp-8]` and then `fgets(rax, 256, stdin)`. So the saved rbp controls
rax, and also where the next line is written.

1. First line: set rbp to 0x404820 and return to `main+12`. The second line is then written at 0x404818.
2. Second line: store `/bin/sh`, the address of `syscall`, and a sigreturn frame for
   `execve("/bin/sh", 0, 0)`. Set rbp to 0x404008 and return to `main+12`, so the third line is written at
   0x404000, over the GOT.
3. Third line: replace the GOT entry of `fgets` with `pop rbp; ret`, followed by the address of `/bin/sh` and
   `leave; ret`. Set rbp to 0x17 and return to `main+12` once more.
4. `main+12` sets rax to 0x17 - 8 = 15 and calls `fgets`, which is now `pop rbp; ret`. That only drops the
   return address of the call. rax stays 15, and execution continues with the chain that step 3 left in the
   GOT.
5. `leave; ret` moves the stack to the data from step 2. `syscall` runs `rt_sigreturn`, which loads the fake
   frame, and the frame runs `syscall` again as `execve`.

## Run it
`python3 solve.py run` gives a shell with the local `vuln`.
