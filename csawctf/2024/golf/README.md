# golf

**CSAW CTF Quals, 2024** · pwn · format string, PIE leak

Protections: Full RELRO, no canary, NX, PIE

## Challenge
The program asks for a name, prints it back, then asks for an address in hex and calls that address. `win()`
runs `cat /flag.txt`. The binary is PIE, so the address of `win` is different in every run.

## Bug
The name is used as the format string of `printf`:

```c
fgets(name, 0x400, stdin);
printf("hello: ");
printf(name);              // format string
```

## Exploit
1. Send `%171$p` as the name. Argument 171 is the stack slot 0x18 bytes above the saved rbp of `main`. The
   libc start code keeps the pointer to `main` in this slot, so the program prints the address of `main`.
2. Subtract 0x1223, the offset of `main` in the binary, to get the base address.
3. Send base + 0x1209, the address of `win`. The program calls it.

## Run it
`python3 solve.py` runs the exploit against the local binary. `win` reads `/flag.txt`, not the `flag.txt` in
this folder, so create that file to see a flag.
