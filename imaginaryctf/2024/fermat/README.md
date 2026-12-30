# fermat

**ImaginaryCTF, 2024** · pwn · format string, partial return address overwrite, one_gadget

Protections: Full RELRO, no canary, NX, PIE

## Challenge
The program reads one input, prints it back with `printf` and returns. It aborts if the input contains the
letter `n`, which rules out `%n` writes. The libc is Ubuntu glibc 2.35.

## Bug
There are two bugs in the same few lines (decompiled):

```c
char buf[0x100];
read(0, buf, 0x128);                      // 0x28 bytes too many
if (strchr(buf, 'n')) __assert_fail(...);
printf(buf);                              // format string
```

The overflow reaches the return address and there is no canary. But PIE and ASLR are on and `main` runs only
once, so the first input has to leak an address and also get a second round.

## Exploit
1. Send `|%39$p|`, padding up to the return address (0x108 bytes), and one extra byte, 0x6d. Argument 39 is
   the return address itself, so `printf` leaks a libc address.
2. The extra byte gives the second round. `main` normally returns to libc offset 0x29d90, inside
   `__libc_start_call_main`. With the low byte changed to 0x6d it returns to 0x29d6d, a few instructions
   before the call to `main`, so `main` runs again. ASLR never changes the low byte, so this needs no leak.
3. In the second input, overflow with a full chain: a saved rbp that points to writable libc memory, then
   `pop r12; pop r13; ret`, two zeros, and a one_gadget (libc + 0xebd52). The zeros and the writable rbp
   satisfy the conditions of the gadget. The chain fills the 0x128 bytes exactly.

## Run it
`python3 solve.py run` gives a shell with the local `vuln_patched`. It waits 5 seconds between the two inputs.
