# jitinator

**M\*CTF Quals, 2024** · pwn · JIT compiler, code generation bugs, RWX memory

Protections: Partial RELRO, no canary, NX, PIE

## Challenge
A small virtual machine with four 32-bit registers. The menu loads up to 1000 bytes of bytecode, runs it in an
interpreter, or compiles it to x86-64 code and runs that instead. The compiled code goes into an RWX region at
the fixed address 0x400000000. Nothing in the program reads a flag, so the goal is code execution.

The handout has the full C++ source and `asm.py`, an assembler that turns a `code.asm` text file into
bytecode.

## Bug
The compiler accepts bytecode that the interpreter rejects. The interpreter uses `registers.at(reg)`, which
throws for a register number above 3. For `MOVRV`, which loads a constant into a register, the compiler uses a
`switch` without a `default` (from `jitex/vm.cc`, shortened):

```cpp
int MOVRV::compile(byte* memory,size_t pos) {
  switch(reg) {
    case 0: memory[pos++] = 0xb8; break;   // mov eax, value
    ...
    case 3: memory[pos++] = 0xba; break;   // mov edx, value
  }
  *(uint32_t*)(memory+pos) = value;
  return 5;
}
```

With `reg = 4` no opcode is written. The 4 bytes of `value` land where the instruction should start, and the
CPU runs them as code. `XORRV` and `ADDRV` have the same mistake.

The jumps are wrong too. `JUMP`, `JE` and `JL` store `jump_value-2` as the offset, but an x86 short jump
already counts from the end of its own 2 bytes. Each compiled jump lands 2 bytes too early, so it runs the
last 2 bytes of the code that it should skip.

## Status
No solve script was kept for this challenge. This folder only has the files from the handout, and the section
above comes from reading the source.
