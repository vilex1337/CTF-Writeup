# navivm

**LakeCTF Finals, 2026** · pwn · VM escape, out-of-bounds write, sigreturn, vDSO, Syscall User Dispatch

Protections: Full RELRO, canary, NX, PIE, static, 32-bit x86

## Challenge
A small VM with 256 registers, a data area that can grow and shrink (`brk`), and the instructions add, sub, mul, mov, brk
and out. The program runs in a child process that first turns on Syscall User Dispatch: from then on every system call only
raises SIGSYS. The switch is in a read-only page. The result goes back through shared memory, so the VM needs no system
calls, and an attacker cannot make one.

## Bug
The check for memory operands subtracts from an unsigned size:

```c
idx <= state->data_size - sizeof(int32_t)
```

After `brk` shrinks the data to 2 bytes, `2 - 4` wraps around to 0xfffffffe. Every offset is accepted, also negative ones.

## Exploit
1. Six `brk` instructions put the data directly behind the VM state on the heap and then shrink it to 2 bytes.
2. Read three pointers in front of it: the vDSO address and a stack address from the thread control block, which a static
   binary keeps at the start of the heap, and a pointer into the binary.
3. Overwrite `state->data` with the stack address. Memory operands now read and write the stack.
4. Build a fake signal frame there, and replace the return address of `process_ins` with `__kernel_rt_sigreturn` in the
   vDSO.
5. The filter has one exception. The kernel lets the `sigreturn` code of the 32-bit vDSO through, because signal handlers
   must be able to return. But it only compares the address of the instruction, not the number of the system call:

   ```c
   // arch_syscall_is_vdso_sigreturn(), arch/x86/entry/vdso/vma.c
   regs->ip == vdso + image->sym_vdso32_rt_sigreturn_landing_pad
   ```

   So the first `int 0x80` loads the fake frame, with `eax` = 11 (`execve`), `ebx` = `"/bin/sh"` and `eip` = the same
   `int 0x80`. The second time, this instruction runs `execve`. A new program starts without the filter, so the shell works
   normally.

## Run it
`python3 solve.py` runs the exploit against the local binary. It uses a copy in `/tmp`, because the length of the folder
name changes the heap. `VDSO_OFFSET` in the script is the distance from `__kernel_vsyscall` to `__kernel_rt_sigreturn`. It
depends on the kernel: 0x40 on Linux 7.4, 0x30 on the contest server.
