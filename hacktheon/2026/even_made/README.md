# even_made

**HackTheon Sejong, 2026** · pwn · restricted shellcode, seccomp, exit-signal side channel

Protections: Full RELRO, no canary, NX, PIE

## Challenge
The program reads the flag into a global buffer, then reads up to 0x900 bytes of shellcode and runs them. The
goal is to leak the flag under these limits:
- Every shellcode byte must be even.
- seccomp allows only `nanosleep`, so the shellcode cannot print anything.
- `ualarm(500, 0)` kills the process after 500 microseconds.
- All registers except `rsp` are cleared. The code page is not writable, so the shellcode cannot decode itself.

## Bug
The shellcode still decides how the process dies, and the service showed that in its output:
- an endless loop ends with SIGALRM: `Alarm clock`
- `hlt`, a privileged instruction, ends with SIGSEGV: `Segmentation fault`

So every connection answers one yes/no question about the flag. Measuring time instead would give a
difference of at most 500 microseconds, which is easily lost in network jitter.

## Exploit
1. PIE hides the flag's address, but the `call` into the shellcode leaves a return address, `base + 0x15c6`, on
   the stack. The flag is at `base + 0x4080`, so the shellcode must add 0x2aba.
2. The lowest opcode bit of `add` selects the operand size: the 8-bit forms are even, all larger forms are odd.
   So the addition is done one byte at a time, with `adc` passing the carry on:
   ```asm
   pop  rax                    ; return address
   add  al, 0xba
   adc  ah, 0x2a
   push rax
   adc  byte ptr [rsp+2], 0
   pop  rsi                    ; address of the flag
   ```
3. `lodsb` repeated `i + 1` times leaves `flag[i]` in `al`.
4. Loop if `flag[i] >= guess`, otherwise run `hlt`. `guess` is a shellcode byte, so it must be even as well. A
   binary search over the even values takes 7 questions and finds everything except the lowest bit.
5. For the lowest bit, `shr al, 1` moves it into the carry flag, and `jb` picks the loop or `hlt`.
6. Ask each question three times and take the majority. The addition loses a carry for 3 of 4096 possible base
   addresses, and then the shellcode crashes whatever the answer is.

## Run it
`python3 solve.py` leaks `./flag` through the local `./prob` (needs libseccomp). It starts `prob` from bash,
because bash prints the two messages. `python3 solve.py HOST PORT` targets a remote service.
