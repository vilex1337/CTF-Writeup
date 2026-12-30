# speedpwn2

**SekaiCTF, 2025** · pwn · out-of-bounds write, tcache poisoning, top chunk overwrite, GOT overwrite

Protections: Partial RELRO, canary, NX, no PIE (glibc 2.39)

## Challenge
A small paint program. The canvas is a heap buffer. `p` writes one byte at a row and column, `r` allocates a
new canvas and frees the old one, and the canvas is printed before every command.

## Bug
`p` does not check the coordinates, and they can be negative. It writes one byte at any distance from the
canvas:

```c
scanf("%d %d %hhx", &arg1, &arg2, &arg3);
my_canvas.data[arg1 * my_canvas.size_y + arg2] = arg3;
```

## Exploit
1. Resize until a free chunk for a 10x10 canvas is in the tcache. The tcache lists are at the start of the
   heap, in front of the canvas. Change the lowest byte of the list head from 0x20 to 0x40, and the next 10x10
   canvas overlaps the header of the top chunk.
2. Set the size field of the top chunk to 0xa81, much smaller than the real size. Then send a number with
   0xaf0 digits. `scanf` keeps the digits in a heap buffer of 0x800 bytes and enlarges it to 0x1000 with
   `realloc`. The top chunk looks too small for that, so `realloc` moves the buffer and frees the old chunk
   into the unsorted bin.
3. The start of this free chunk, with two libc pointers, is inside the canvas. The program prints it.
4. Overwrite the tcache head for 400 bytes with 0x404080, an unused address behind the global variables, and
   create a 20x20 canvas there. The old canvas gets the size field 0x41 first, so that `free` accepts it.
5. The GOT entry of `free` is 0x80 bytes in front of the new canvas. Write `system` over it, and `/bin/sh`
   into the canvas. The next resize calls `free(canvas)`, which starts a shell.

## Run it
`python3 solve.py` runs the exploit against the local binary.
