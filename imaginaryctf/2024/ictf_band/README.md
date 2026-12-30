# ictf_band

**ImaginaryCTF, 2024** · pwn · stack overflow, stack data leak, one_gadget

Protections: Full RELRO, no canary, NX, PIE

## Challenge
A stripped binary with a menu for a band: name a song, join, write lyrics, exit. "Exit" asks a few questions
before it leaves. The libc is Ubuntu glibc 2.35.

## Bug
Two handlers fill a fixed stack buffer with `fread`, using a length that the user types (decompiled):

```c
char mail[52];                    // "Name a song", pre-order form
scanf("%d", &count);
fread(mail, 1, count, stdin);
puts(mail);

char background[208];             // "Exit", questionnaire
scanf("%d", &age);
fread(background, 1, age, stdin);
```

`fread` does not add a terminating zero, so `puts` prints my input and then the old stack data behind it. The
second read is used as a plain overflow of the return address.

## Exploit
1. Reach the pre-order form with menu 1, slot 0, 0 albums, `y`. Send 8 bytes. `puts` continues with an old
   pointer to `_dl_fini` in ld.so, which gives the libc base.
2. Do it again with 32 bytes. The next value is now the address of `stdout` in the binary's `.bss`, which
   gives the PIE base.
3. Choose menu 4. The age is the read length, so enter the payload length plus one: `scanf` leaves a newline
   behind, and `fread` takes it as the first byte.
4. The return address is 0x168 bytes after the start of the buffer. Write a saved rbp that points to the
   binary's data page, then `pop r12; pop r13; ret`, two zeros, and a one_gadget (libc + 0xebce2).

## Run it
`python3 solve.py run`. If a leaked address contains a zero or newline byte, the leak is cut short; run it again.

Step 1 assumes that the loader is mapped 0x22b000 bytes above libc. Two newer kernels changed this distance:
- Since Linux 5.18, libc is aligned to 2 MB when it is on a normal disk. To avoid this, start the exploit from the root
  of the repo with `./run_local.sh imaginaryctf/2024/ictf_band python3 solve.py run`.
- Since Linux 6.9, the vDSO is mapped between libc and the loader. On Linux 7.4 this adds 0x8000 bytes, so change
  `0x231040` in the script to `0x239040`.
