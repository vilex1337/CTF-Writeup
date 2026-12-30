# sp33d1

**Midnight Sun CTF Quals, 2025** · pwn · PowerPC, stack overflow, ROP gadget

Protections: Partial RELRO, NX, no PIE, static, PowerPC; no canary in the program's own code

## Challenge
A static 32-bit PowerPC binary (big-endian). `main` reads one line and returns. `win(cmd)` calls
`system(cmd)`, but nothing calls `win`.

## Bug
`main` reads the line with `gets` into a stack buffer at `r1 + 8` (`r1` is the stack pointer). The frame is
0x20 bytes, and the return address is saved at `r1 + 0x24`, in the frame of the caller. This is 0x1c bytes
after the start of the buffer.

## Exploit
`win` takes its argument in `r3`, but `main` returns with `r3` = 0, so a jump straight to `win` would call
`system(0)`. The libc code in the binary has a gadget at 0x100514b0 that loads a function and its argument
from the stack:

```
lwz   r9, 0x10(r1)
lwz   r3, 0x14(r1)
mtctr r9
bctrl
```

1. Send 0x1c bytes of filler, the address of the gadget, and then 16 times the pair `win`, address of
   `/bin/sh`. The string is in the static libc, at 0x10077a8c.
2. After `main` returns, `r1 + 0x10` and `r1 + 0x14` hold the second pair. The gadget calls `win("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary. The binary is PowerPC, so `qemu-user` is needed
(`qemu-ppc`).
