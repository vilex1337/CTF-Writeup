# gymnotes

**hack.lu CTF, 2024** · pwn · integer truncation, heap overflow, function pointer overwrite, shellcode

Protections: Full RELRO, canary, NX, PIE (glibc 2.39)

## Challenge
A note manager. The menu functions are called through `optionFuncs`, a table of pointers on the heap. The helper
`allowFunctionsExec` can make its page executable, but `main` calls it with a mode that does nothing.

## Bug
The length from `getline` is stored in a `short`. For a line of 0x10001 bytes it is 1, so the check passes, and
`strcpy` copies everything up to the first zero byte into a 1000-byte note:

```c
short nread = getline(&line, &len, stdin);
if (nread >= MAX_NOTE_SIZE) { ... return; }
strcpy(notes[option].data, line);
```

## Exploit
1. Option 3 (delete) is not implemented and prints its own address. This gives the PIE base.
2. Add a note, padded with zero bytes to 0x10001 bytes. It starts 0x978 bytes before the table and reaches it.
3. Write the address of `allowFunctionsExec` into the entry of option 2. An address needs two zero bytes at the
   top, but `strcpy` writes only one, so edit the note twice, the first time with one byte more.
4. Choose option 2. The call passes no arguments, so `mode` is what is left in `rsi`. With this libc it is the
   menu number, 2. An even mode makes the page executable and prints its address.
5. Edit again to put this stub at the start of the table, and point option 4 at its second instruction:
   `syscall; xor rdi, rdi; mov rsi, rdx; xor rdx, rdx; add dl, 0xff; jmp` (back to `syscall`).
6. Choose option 4. `main` calls it with `eax` = 0 and its address in `rdx`, so the stub runs
   `read(0, stub + 2, 0xff)`. The `execve` shellcode sent now lands right after the `syscall` and runs next.

## Run it
`python3 solve.py` runs the exploit against the local binary. It depends on random addresses: 145 of 160 local
runs worked. The others had an address with a zero byte or a newline in it, which cuts the text short.
