# shrimple

**PatriotCTF, 2024** · pwn · stack overflow, strncat, ret2win

Protections: Partial RELRO, no canary, NX, no PIE

## Challenge
The program reads a line three times and appends it to a fixed sentence. A function `shrimp` prints `/flag.txt`,
but nothing calls it.

## Bug
The limit of `strncat` is the number of characters to append, not the space that is left:

```c
char s[64], dest[64];                                 // dest: rbp - 0x40
fgets(s, 50, stdin);
strcpy(dest, "so easy and so shrimple, have fun!");   // 0x22 characters
strncat(dest, s, 0x32);                               // up to 49 more
```

## Exploit
The return address is 0x48 bytes after the start of `dest`, so 0x26 bytes of padding after the sentence reach it.
But `strncat` stops at the first zero byte: it copies only the three non-zero bytes of the new address, and the
old return address, which points into libc, has six. The other three bytes must become zero too.

1. Round 1 uses 0x28 bytes of padding, two too many. The terminator of `strncat` clears byte 5 of the return
   address.
2. Round 2 uses 0x27 bytes of padding and clears byte 4.
3. Round 3 uses 0x26 bytes. The new address lands on bytes 0 to 2, and the terminator clears byte 3.
4. `main` returns to 0x401282, which is `shrimp+5`. This skips `endbr64` and `push rbp`, so the stack stays
   aligned to 16 bytes.

## Run it
`shrimp` opens the absolute path `/flag.txt`, so create that file for a local test. Then `python3 solve.py` runs
the exploit against the local binary.
