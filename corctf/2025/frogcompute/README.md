# frogcompute

**corCTF, 2025** · pwn · array underflow, return address overwrite, brainfuck

Protections: Partial RELRO, canary, NX, PIE

## Challenge
An interpreter for brainfuck programs of fewer than 90 instructions, with 256 one-byte cells on the stack and no
input or output instructions. `mmio_dump_flag` prints `flag.txt`, but it only runs if the instruction pointer
reaches 431136.

## Bug
`+` and `-` check the upper end of the cells but not the lower end. The size used in this check is stored
directly in front of the cells:
```c
struct { size_t size; char cells[256]; } mem;      // size = 256
if (&mem.cells[mem.size - 1] < &mem.cells[ptr]) { puts("Out of bounds data access"); return 1; }
```

## Exploit
The program is `<<<<<<<<-[-[+...+>>>>>>>>]>>>>>>>>+]`, with 0x31 `+` signs in the inner loop.

1. `<<<<<<<<-` goes back to the lowest byte of `size` and changes 0x100 to 0x1ff. The first pass of the loop
   turns it into 0x12f, so cells up to 0x12e can be changed.
2. The loop walks up the stack in steps of 8, so it only touches the lowest byte of each 8-byte value. It adds
   0x31 to a byte that is not zero and leaves a zero byte as it was.
3. The lowest byte of the canary (cell 0x100) is always zero, so the canary does not change.
4. The return address (cell 0x110) changes from offset 0x1435 to 0x1466 in the binary, the start of
   `mmio_dump_flag`. No address leak is needed, because only the lowest byte changes.
5. Behind cell 0x12e the check fails, and the interpreter returns into `mmio_dump_flag`.

## Run it
`python3 solve.py` runs the exploit against the local binary and prints the flag.
