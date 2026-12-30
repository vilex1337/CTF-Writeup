# synthesizer-rack

**Cyber League Major, 2026** · pwn · type confusion, arbitrary read and write

Protections: Full RELRO, canary, NX, PIE

Not solved during the contest. The exploit was tested on a local copy.

## Challenge
A rack with 8 slots. Each slot holds an oscillator, a filter, an envelope or an LFO, and the menu can add,
edit, "play", "record" and delete them, with 20 operations per session. There is no win function, so the goal
is a shell.

## Bug
Every module is a `malloc(0x40)` object, but its type is stored in a separate global array. "Repatch" changes
the type and leaves the object as it is:

```c
module_types[slot] = new_type;     // modules[slot] keeps its old content
```

So the same bytes can be written as a filter and then used as an oscillator. Bytes 16 to 23 of the filter's
label are the size of the oscillator's output buffer, and bytes 24 to 31 are the pointer to that buffer.
"Record" prints the buffer and "play" fills it, so they become an arbitrary read and an arbitrary write.

## Exploit
1. Add a filter and open "Module info". It prints the function pointer `cmd_preprocessor`, which holds the
   address of `noop_preprocess`. This gives the PIE base.
2. Write a label with size 8 and the address of `puts@got`, repatch to oscillator, and record. The GOT is
   read-only but still readable, so this leaks libc.
3. Repatch to filter, set the pointer to `cmd_preprocessor`, repatch to oscillator, and play the address of
   `system`. The pointer is in `.data`, which stays writable under Full RELRO.
4. The main loop calls `cmd_preprocessor(line)` on every menu line before it parses it. The next line is
   `/bin/sh`, so the program runs `system("/bin/sh")`.

## Run it
The handout has only `chall`. The `libc.so.6` and `ld-linux-x86-64.so.2` in this folder come from the
`brewstar-firmware` handout (Ubuntu glibc 2.39-0ubuntu8.8).

```sh
patchelf --set-interpreter ./ld-linux-x86-64.so.2 --set-rpath . --output chall_patched chall
python3 solve.py              # local, or: python3 solve.py HOST PORT
```
