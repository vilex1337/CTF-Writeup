# notepad2

**1337UP LIVE CTF, 2024** · pwn · format string on the heap, GOT overwrite

Protections: Partial RELRO, canary, NX, no PIE · glibc 2.38

## Challenge
A note manager: create, view and remove up to ten notes. Each note is a string of up to 149 characters on the
heap. There is no win function, so the goal is a shell.

## Bug
`viewNote` uses the note as the format string:

```c
printf(notepad[idx]);
```

`%n` writes through a pointer taken from the arguments, which are on the stack. The note is on the heap, so an
address written in the note cannot be used as an argument. The exploit needs pointers that are already there.

## Exploit
1. View a note with `%13$p`. It prints the return address of `main`, which is libc + 0x28150.
2. Remove this note. The first call to `free` fills its GOT entry (`0x404000`) with the real libc address.
3. Argument 8 is the saved `rbp` of `viewNote`. It points to argument 12, the saved `rbp` of `main`. So
   `%4210688c%8$lln` writes 0x404000 into argument 12, which makes it a pointer to the GOT entry of `free`.
4. Write the low 2 bytes of `system` with `%12$n`. Then move the pointer to 0x404002 with `%8$hn` and write the
   next 2 bytes with `%12$hn`. The upper 4 bytes are already right, because both functions are in libc.
5. Create a note `/bin/sh` and remove it. `free(note)` now runs `system("/bin/sh")`.

`main` only leaves through `exit`, so its damaged saved `rbp` does not cause a crash.

## Run it
In `challenge/`, `python3 solve.py local` opens a shell on the local binary.
