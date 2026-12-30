# pwn2

**PTITCTF, 2024** · pwn · global buffer overflow, shellcode

Protections: Full RELRO, canary, NX, no PIE

## Challenge
The program maps a page that is readable, writable and executable, reads a name into it, and reads a student ID
into a global buffer. If the global `a`, which starts as 1, is 0xcafebabe, it calls the page as a function.

## Bug
The student ID is read with a limit of 60, but its buffer has 50 bytes, and `a` is 0x34 bytes after its start:

```c
char buffer[0x32];              // 0x404060
int a;                          // 0x404094

fgets(page, 60, stdin);         // name
fgets(buffer, 60, stdin);       // student ID
if (a == 0xcafebabe)
    ((void (*)(void))page)();
```

## Exploit
1. As the name, send the `/bin/sh` shellcode of pwntools (48 bytes). It has no newline, so `fgets` stores all of
   it.
2. As the student ID, send 0x34 bytes of padding and then 0xcafebabe, which lands in `a`.
3. The program calls the page and runs the shellcode. NX does not matter, because the program made this page
   executable itself.

## Run it
`python3 solve.py` runs the exploit against the local binary.
