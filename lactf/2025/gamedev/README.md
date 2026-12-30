# gamedev

**LA CTF, 2025** · pwn · heap overflow, GOT overwrite, one_gadget

Protections: Partial RELRO, no canary, NX, PIE (glibc 2.36)

## Challenge
A level editor. A level is a heap chunk with eight `next` pointers and 0x20 bytes of data. The menu can
create, edit and print levels and follow a `next` pointer. The program first prints the address of `main`.

## Bug
`edit_level` reads twice as much as the data field can hold:

```c
struct Level { struct Level *next[8]; char data[0x20]; };
...
fgets(curr->data, 0x40, stdin);
```

The extra bytes overwrite the start of the next chunk: its size, `next[0]` and `next[1]`.

## Exploit
1. Create level A in slot 0 and level B in slot 1 of the start level. They are neighbours on the heap.
2. Edit A: 0x28 bytes of filler, the old chunk size 0x71, then two fake `next` pointers for B,
   `puts@got - 0x20` and `fgets@got - 0x20`, computed from the address of `main`. The data field is at offset
   0x40, so the data of these fake levels is `malloc@got` and `exit@got`.
3. `fgets` took only 63 of these 64 bytes. The last NUL byte spoils the next menu choice, so send "Reset"
   twice. Then follow B and `next[0]` and print the level: this leaks `malloc` and gives the libc base.
4. Follow B and `next[1]` and edit the level. This replaces `exit@got` with a one_gadget at libc + 0xd511f.
5. Choose "Exit". `exit(0)` sets `rdi` to 0, which this gadget needs, and the gadget runs `execve("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary. 463 of 480 local runs worked; the others had a
newline byte in an address, where `fgets` stops.
