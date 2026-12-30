# CTF writeups

Writeups and exploits for 46 CTF challenges, mostly binary exploitation (pwn), with some reversing, kernel
and web. Every folder has a short README (what the program does, the bug, the exploit), the solve script and
the challenge files.

The scripts use [pwntools](https://github.com/Gallopsled/pwntools). Some exploits depend on random addresses,
so if a run fails, try again.

## Cyber League 2026 Major

Not solved during the contest, tested on a local copy.

| Challenge | Category | Topics |
|---|---|---|
| [abyssal-descent](<cyberleague/2026/abyssal-descent>) | pwn | use after free, vtable overwrite, ROP under seccomp |
| [brewstar-firmware](<cyberleague/2026/brewstar-firmware>) | pwn | heap overflow, tcache poisoning, House of Apple 2 |
| [greenhouse-monitor](<cyberleague/2026/greenhouse-monitor>) | pwn | stack overflow, canary leak, ROP |
| [synthesizer-rack](<cyberleague/2026/synthesizer-rack>) | pwn | type confusion, arbitrary read and write |
| [vinyl-scratch](<cyberleague/2026/vinyl-scratch>) | pwn | format string, function pointer overwrite |

## HackTheon Sejong 2026

| Challenge | Category | Topics |
|---|---|---|
| [even_made](<hacktheon/2026/even_made>) | pwn | restricted shellcode, seccomp, exit-signal side channel |
| [immutable](<hacktheon/2026/immutable>) | pwn | stack overflow, overwriting a local variable |

## WannaGame Championship 2024

| Challenge | Category | Topics |
|---|---|---|
| [ll](<wannagame/2024/ll>) | pwn | uninitialized pointer, use after free, tcache poisoning, exit handlers |
| [profcom](<wannagame/2024/profcom>) | pwn | shellcode, seccomp denylist, thread-local storage |

## LakeCTF 2024 Quals

| Challenge | Category | Topics |
|---|---|---|
| [bankplusplus](<lakectf/2024/bankplusplus>) | pwn | heap overflow, type confusion, fake vtable |

## GlacierCTF 2024

| Challenge | Category | Topics |
|---|---|---|
| [letterbox](<glacierctf/2024/letterbox>) | pwn, web | use after free, filter bypass, server-side template injection |
| [genieinaelf](<glacierctf/2024/genieinaelf>) (unfinished) | pwn | arbitrary byte write, /proc/self/mem |

## 1337UP LIVE CTF 2024

| Challenge | Category | Topics |
|---|---|---|
| [babykernel](<1337/2024/babykernel>) | pwn | Linux kernel, stack leak, stack overflow, ret2usr |
| [floormatmegasale](<1337/2024/floormatmegasale>) | pwn | format string, variable overwrite |
| [notepad](<1337/2024/notepad>) | pwn | heap, use after free, tcache poisoning |
| [notepad2](<1337/2024/notepad2>) | pwn | format string on the heap, GOT overwrite |
| [retro2win](<1337/2024/retro2win>) | pwn | stack overflow, ret2win |
| [slotmachine1](<1337/2024/slotmachine1>) | misc | predictable random numbers |
| [slotmachine2](<1337/2024/slotmachine2>) | pwn | stack overflow, variable overwrite |
| [uap](<1337/2024/uap>) | pwn | heap, use after free, function pointer overwrite |
| [bugsquash1](<1337/2024/bugsquash1>) (no solve script) | reversing | Unity game, .NET, AES |

## M*CTF 2024 Quals

| Challenge | Category | Topics |
|---|---|---|
| [oneshot](<mctf/2024/oneshot>) | pwn | arbitrary write, return address overwrite, ROP with `gets` |
| [vds](<mctf/2024/vds>) | pwn | shellcode, seccomp blacklist bypass, `openat2` |
| [Achilles](<mctf/2024/Achilles>) (no solve script) | python jail | `eval`, Unicode identifiers |
| [jitinator](<mctf/2024/jitinator>) (no solve script) | pwn | JIT compiler, code generation bugs, RWX memory |

## AlpacaHack Round 6 (Pwn) 2024

| Challenge | Category | Topics |
|---|---|---|
| [catcpy](<alpacactf/2024/catcpy>) | pwn | stack overflow, ret2win |
| [inbound](<alpacactf/2024/inbound>) | pwn | negative array index, GOT overwrite |
| [wall](<alpacactf/2024/wall>) | pwn | off-by-one null byte, stack pivot, GOT overwrite |
| [ideabook](<alpacactf/2024/ideabook>) (unfinished) | pwn | heap, out-of-bounds index, heap overflow |

## ImaginaryCTF 2024

| Challenge | Category | Topics |
|---|---|---|
| [bopity](<imaginaryctf/2024/bopity>) | pwn | stack pivot, SROP, GOT overwrite |
| [fermat](<imaginaryctf/2024/fermat>) | pwn | format string, partial return address overwrite, one_gadget |
| [ictf_band](<imaginaryctf/2024/ictf_band>) | pwn | stack overflow, stack data leak, one_gadget |
| [imgstore](<imaginaryctf/2024/imgstore>) | pwn | format string, return address overwrite, one_gadget |
| [onewrite](<imaginaryctf/2024/onewrite>) | pwn | arbitrary write, libc GOT, pointer guard, exit handlers |
| [ropity](<imaginaryctf/2024/ropity>) | pwn | stack overflow, stack pivot, GOT overwrite |

## HITCON CTF 2024 Quals

| Challenge | Category | Topics |
|---|---|---|
| [setjmp](<hitcon/2024/setjmp>) | pwn | use after free, tcache double free, `__free_hook` |

## UIUCTF 2024

| Challenge | Category | Topics |
|---|---|---|
| [pwnymalloc](<uiuctf/2024/pwnymalloc>) | pwn | custom heap allocator, fake chunk, overlapping chunks |
| [rusty_pointer](<uiuctf/2024/rusty_pointer>) | pwn | Rust, use after free, tcache poisoning, `__free_hook` |
| [syscall](<uiuctf/2024/syscall>) | pwn | shellcode, seccomp filter bypass |
| [backup_power](<uiuctf/2024/backup_power(not solved yet)>) (unfinished) | pwn | MIPS, stack overflow, return address check |

## AKASEC CTF 2024

| Challenge | Category | Topics |
|---|---|---|
| [badtrip](<akasec/2024/badtrip>) | pwn | shellcode, byte filter bypass, thread-local storage |
| [goodtrip](<akasec/2024/goodtrip>) | pwn | shellcode, byte filter bypass, GOT |
| [rev-grip](<akasec/2024/rev-grip>) | reversing | anti-debugging, packed code, XOR |
| [rev-paranoia](<akasec/2024/rev-paranoia>) | reversing | weak PRNG seed, XOR stream |
| [warmup](<akasec/2024/warmup>) | pwn | stack overflow, stack pivot, ROP |
| [yapping](<akasec/2024/yapping>) | pwn | stack overflow, loop counter overwrite, frame pointer control |
