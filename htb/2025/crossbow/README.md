# crossbow

**HTB Cyber Apocalypse, 2025** · pwn · negative array index, stack pivot, ROP, mprotect shellcode

Protections: Partial RELRO, no canary in the program's own code, NX, no PIE, static (musl libc)

## Challenge
The program asks for a target number and one line of text. It stores the text in a new heap buffer, and the
address of the buffer in a local array of four pointers.

## Bug
The target number is used as an array index without any check:

```c
char *targets[4];                 // local array of training(), passed to target_dummy()
...
scanf("%d%*c", &i);
targets[i] = calloc(1, 128);
fgets(targets[i], 128, stdin);
```

## Exploit
1. Choose target -2. The array is at the bottom of the frame of `training`, right above the frame of
   `target_dummy`. So `targets[-1]` is the return address of `target_dummy`, and `targets[-2]` is its saved
   rbp. The program overwrites this saved rbp with the address of the heap buffer.
2. `target_dummy` returns normally with the new rbp. Later the `leave` of `training` copies rbp to rsp, so the
   text in the heap buffer becomes the stack.
3. `fgets` takes at most 127 bytes, so the text is a short ROP chain. It reads up to 0x300 more bytes to
   0x40f800, an unused part of the last writable page, and moves the stack there with `pop rsp`.
4. The second chain calls `mprotect` to make this page executable and jumps to the `/bin/sh` shellcode at
   0x40f900.

## Run it
`python3 solve.py` runs the exploit against the local binary.
