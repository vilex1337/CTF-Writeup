# backup_power

**UIUCTF, 2024** · pwn · MIPS, stack overflow, return address check

**Not solved yet.** This page describes the challenge and how far `solve.py` gets.

Protections: Partial RELRO, no PIE, executable stack (32-bit big-endian MIPS, statically linked)

## Challenge
The service runs under `qemu-mips`. It asks for a username, a password and a command, and accepts only the
commands `shutdown` and `shutup`. `main` also contains a `system` command, which joins four strings (`arg1` to
`arg4`) and runs them, but it is not in the list of allowed commands. The goal is to reach that `system` call.

## Bug
The username `devolper` skips the password and calls `develper_power_management_portal`, which uses `gets`:

```c
void develper_power_management_portal(int cfi) {
    char buffer[4];
    gets(buffer);
    if (return_address != cfi)      // read back from the stack
        __stack_chk_fail();
}
```

This function has no canary. Instead, the saved return address must be equal to the argument `cfi`, which
`main` computes as `a * b + c`. With the default values this is 2048 * 2048 + 2828 = 0x400b0c, the correct
return address.

The saved registers `s1` to `s7` start 12 bytes after the start of `buffer`, and the return address is at 44
bytes. When the function returns, `main` copies `s1`, `s2`, `s3` into `a`, `b`, `c`, and `s4` to `s7` into the
first 4 bytes of `arg1` to `arg4`.

## Current state
- `solve.py` sends 40 bytes. They overwrite `s1` to `s7` but not the return address, so the check passes and
  the program prints `Only developers should see this`. The overflow controls `a`, `b`, `c` and the arguments.
- The second login fails with `develper anger!!!`, because `main` wants `a`, `b` and `c` to be at most 10000
  and the payload set `a` to 0x31313131.
- The script packs addresses as 64-bit little-endian, but this target needs 32-bit big-endian.
- Still missing: a payload that keeps `a`, `b` and `c` valid and moves the return address to the `system`
  call.

## Run it
`qemu-mips ./backup-power` starts the program locally.
