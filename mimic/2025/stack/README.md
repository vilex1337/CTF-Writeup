# stack

**Qiangwang Mimic Defense CTF, 2025** · pwn · stack overflow, stack leak, ROP with mprotect, seccomp

Protections: Full RELRO, no canary, NX, no PIE, stripped (glibc 2.35)

## Challenge
The program asks for a name, prints it, asks "Any thing else?" and ends with an `exit` system call. A seccomp
filter kills the process on `open`, `execve` and `execveat`.

## Bug
Both inputs can be longer than their buffers, and the name gets no terminator:

```c
char name[0x10];
read(0, name, 0x18);
printf("Hello, %s!\n", name);
...
char buf[0x60];
read(0, buf, 0x200);
```

## Exploit
1. Send exactly 0x10 bytes as the name. `printf` also prints the saved `rbp` behind it, a stack address.
2. With the second input, return to 0x40139b, where the name is printed, and then to `call puts` at 0x40142f
   in `main`. In glibc 2.35, `printf` leaves `rdi` pointing to a stack record that starts with the address of
   `funlockfile`, so `puts` prints a libc address. `main` then asks both questions again.
3. The second input is now a ROP chain: libc gadgets set the registers, and the program's own `syscall`
   instruction calls `mprotect`. It makes two pages executable, starting with the page of the leaked address.
4. The chain returns into shellcode directly behind it. It opens `flag` with `openat` and prints it with
   `sendfile`. The filter blocks neither.

## Run it
`python3 solve.py` runs the exploit against the local binary and prints the flag. 20 of 24 local runs worked.
A run fails when one of the two leaked addresses contains a zero byte, because `printf` and `puts` stop there.
