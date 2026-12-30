# CTF writeups

Writeups and exploits for 166 challenges from 77 CTF events. Most are binary exploitation (pwn), 7 of them in the
Linux kernel. The rest is reversing, web and misc. Every folder has a short README (what the program does, the bug, the
exploit), the solve script and the challenge files.

## Where to start

**Linux kernel**

- [throughthewall](<b01lersctf/2026/throughthewall>): an out-of-bounds write becomes a write to the page cache, the idea behind Dirty Pipe
- [babykernel](<uiuctf/2025/babykernel>): use after free, fake `tty_struct`, stack pivot
- [procrastination](<mctf/2025/procrastination>): double free in a custom kernel allocator, on Linux 6.17

**User space**

- [navivm](<lakectf/2026/navivm>): escape from a small VM, and a hole in the system call filter
- [gun](<lakectf/2026/gun>): from ten bit flips to a shell
- [merger](<kalmar/2025/merger>): a double free inside `realloc`, then the exit handlers of libc
- [new-mitigations](<lakectf/2025/new-mitigations>): heap exploitation on glibc 2.42

**Other architectures**

- [charful](<damctf/2025/charful>): 32-bit ARM, where `char` is unsigned by default
- [outdated](<sekaictf/2025/outdated>): MIPS, through the saved global pointer

## Running the exploits

The exploits were tested against the program in their folder, on Linux x86-64. The few that are unfinished or have no
script are marked in the tables. Most need only Python and [pwntools](https://github.com/Gallopsled/pwntools): run
`python3 solve.py` in the folder. The README of the challenge says if an argument or another tool is needed. Kernel
challenges have a script that builds the exploit and boots the kernel in QEMU.

- Addresses are random, so a run can fail. Try again. If it fails often, the README gives the number and the reason.
- Some exploits use the distance between libc and the memory next to it. Since Linux 5.18, this distance is different when
  the files are on a normal disk. Start these from a RAM disk: `./run_local.sh <folder>`. Their README says so.

## 2026

The Cyber League challenges were solved after the contest.

| Event | Challenge | Category | Topics |
|---|---|---|---|
| b01lers CTF | [priority_queue](<b01lersctf/2026/priority_queue>) | pwn | heap overflow, overlapping chunks, tcache poisoning |
|  | [throughthewall](<b01lersctf/2026/throughthewall>) | pwn | Linux kernel, heap out-of-bounds, pipe buffers, page cache overwrite |
| BKISC CTF | [echo](<bkisc/2026/echo>) | pwn | format string, link_map overwrite, fini_array |
| Cyber League Major | [abyssal-descent](<cyberleague/2026/abyssal-descent>) | pwn | use after free, vtable overwrite, ROP under seccomp |
|  | [brewstar-firmware](<cyberleague/2026/brewstar-firmware>) | pwn | heap overflow, tcache poisoning, House of Apple 2 |
|  | [greenhouse-monitor](<cyberleague/2026/greenhouse-monitor>) | pwn | stack overflow, canary leak, ROP |
|  | [synthesizer-rack](<cyberleague/2026/synthesizer-rack>) | pwn | type confusion, arbitrary read and write |
|  | [vinyl-scratch](<cyberleague/2026/vinyl-scratch>) | pwn | format string, function pointer overwrite |
| HackTheon Sejong | [even_made](<hacktheon/2026/even_made>) | pwn | restricted shellcode, seccomp, exit-signal side channel |
|  | [immutable](<hacktheon/2026/immutable>) | pwn | stack overflow, local variable overwrite |
| LakeCTF Finals | [gun](<lakectf/2026/gun>) | pwn | bit flips, pointer mangling, exit handlers, one_gadget |
|  | [navivm](<lakectf/2026/navivm>) | pwn | VM escape, out-of-bounds write, sigreturn, vDSO, Syscall User Dispatch |
| UofTCTF | [babybof](<uoftctf/2026/babybof>) | pwn | stack overflow, strlen check bypass, ret2win |
| VSL CTF | [highlands](<vsl/2026/highlands>) | pwn | stack overflow, local variable overwrite |
|  | [warden](<vsl/2026/warden>) | pwn | format string leak, stack overflow, ret2win |

## 2025

| Event | Challenge | Category | Topics |
|---|---|---|---|
| AlpacaHack Round 10 (Pwn) | [kangaroo](<alpacactf/2025/kangaroo>) | pwn | integer overflow, function pointer overwrite, format string |
|  | [oyster](<alpacactf/2025/oyster>) | pwn | out-of-bounds write, login bypass |
| ApoorvCTF | [first](<apoorvctf/2025/first>) | pwn | stack overflow, ret2win |
|  | [holyrice](<apoorvctf/2025/holyrice>) | reversing | static analysis, substitution cipher |
| corCTF | [frogcompute](<corctf/2025/frogcompute>) | pwn | array underflow, return address overwrite, brainfuck |
| CSCV Finals | [heapnote-final](<cscv/2025/heapnote-final>) | pwn | integer overflow, out-of-bounds heap access, FILE overwrite, ret2libc |
| CSCV Quals | [heapnote-quals](<cscv/2025/heapnote-quals>) | pwn | heap overflow, top chunk corruption, forged list node, exit handler overwrite |
|  | [horse_say](<cscv/2025/horse_say>) | pwn | format string, GOT overwrite |
|  | [sudoku](<cscv/2025/sudoku>) | pwn | saved rbp overwrite, out-of-bounds write, stack pivot, shellcode |
| Cyber League | [AwaitFlag](<cyberleague/2025/AwaitFlag>) | pwn | wrong return pointer, null byte input, `strcmp` bypass |
|  | [secret](<cyberleague/2025/secret>) | reversing | Zig, brute force, time-based check, bit reversal |
| DamCTF | [charful](<damctf/2025/charful>) | pwn | negative array index, `char` signedness, integer truncation, ARM |
| DDC | [punchcard](<ddc/2025/punchcard>) | pwn | stack overflow, saved rbp overwrite, stack pivot |
| DefCamp CTF Quals | [nulle](<defcamp/2025/nulle>) | pwn | function pointer overwrite, controlled argument |
| DownUnderCTF | [cliche](<downunder/2025/cliche>) | pwn | stack overflow, login bypass |
| EHAX CTF | [cash-memo](<ehax/2025/cash-memo>) | pwn | use after free, unsorted bin leak, tcache poisoning, `__free_hook` overwrite |
|  | [fantastic-doom](<ehax/2025/fantastic-doom>) | pwn | stack overflow, libc leak, ret2libc |
| FCSC | [xortp](<fcsc/2025/xortp>) | pwn | stack overflow, ROP |
| Google CTF Quals | [pwn-playbook](<googlectf/2025/pwn-playbook>) | pwn | out-of-bounds write, global buffer overflow, command filter bypass |
| HCMUS-CTF | [cses](<hcmusctf/2025/cses>) | pwn | global buffer overflow, out-of-bounds read, brute force |
|  | [dragonball](<hcmusctf/2025/dragonball>) | pwn | use after free, double free, tcache_perthread_struct overwrite |
| HKCERT CTF | [childcode](<hkcertctf/2025/childcode>) | pwn | restricted shellcode, seccomp denylist, thread-local storage |
|  | [compress](<hkcertctf/2025/compress>) | pwn | out-of-bounds heap write, fake musl FILE structs, shellcode |
|  | [linkstart](<hkcertctf/2025/linkstart>) | pwn | negative array index, missing string terminator |
|  | [stop](<hkcertctf/2025/stop>) | pwn | stack overflow, ROP, stack pivot, seccomp |
|  | [strange_rop](<hkcertctf/2025/strange_rop>) | pwn | negative array index, return address overwrite, ROP |
| HOLACTF | [babyheap](<holactf/2025/babyheap>) | pwn | fastbin dup, tcache poisoning, pointer guard, exit handlers |
|  | [login](<holactf/2025/login>) | pwn | canary brute force, stack overflow, stack pivot, one_gadget |
|  | [read](<holactf/2025/read>) | pwn | file descriptor leak, procfs, filter bypass |
| HTB Cyber Apocalypse | [contractor](<htb/2025/contractor>) | pwn | stack overflow, partial pointer overwrite, canary bypass |
|  | [crossbow](<htb/2025/crossbow>) | pwn | negative array index, stack pivot, ROP, mprotect shellcode |
|  | [strategist](<htb/2025/strategist>) | pwn | off-by-one, overlapping chunks, tcache poisoning, `__free_hook` |
| idekCTF | [array](<idekctf/2025/array>) | pwn | negative array index, GOT overwrite |
| ImaginaryCTF | [addition](<imaginaryctf/2025/addition>) | pwn | out-of-bounds write, GOT overwrite |
|  | [babybof](<imaginaryctf/2025/babybof>) | pwn | stack overflow, ret2libc |
| IrisCTF | [sqlate](<irisctf/2025/sqlate>) | pwn | authentication bypass, prefix comparison, null byte |
| justCTF | [babyheap](<justctf/2025/babyheap>) | pwn | use after free, tcache poisoning, top chunk overwrite, exit handlers |
|  | [shellcode](<justctf/2025/shellcode>) | pwn | format string, shellcode |
| KalmarCTF | [merger](<kalmar/2025/merger>) | pwn | double free, overlapping chunks, tcache poisoning, exit handlers |
| L3akCTF | [saveget](<l3akctf/2025/saveget>) | pwn | stack overflow, UTF-8 length bypass, ret2win |
|  | [thegoose](<l3akctf/2025/thegoose>) | pwn | missing string terminator, format string, stack overflow, shellcode |
| LA CTF | [2password](<lactf/2025/2password>) | pwn | format string, stack leak |
|  | [gamedev](<lactf/2025/gamedev>) | pwn | heap overflow, GOT overwrite, one_gadget |
|  | [minecraft](<lactf/2025/minecraft>) | pwn | stack overflow, stack pivot, ROP, GOT overwrite |
|  | [state-change](<lactf/2025/state-change>) | pwn | stack overflow, stack pivot, ret2win |
| LakeCTF Quals | [new-mitigations](<lakectf/2025/new-mitigations>) | pwn | use after free, tcache poisoning, FSOP |
| MCTF International | [procrastination](<mctf/2025/procrastination>) | pwn | Linux kernel, custom heap, double free, modprobe_path |
| Midnight Sun CTF Quals | [sp33d1](<midnightsun/2025/sp33d1>) | pwn | PowerPC, stack overflow, ROP gadget |
| NahamCon CTF | [foundmemory](<nahamconctf/2025/foundmemory>) | pwn | use after free, tcache poisoning, tcache struct overwrite, `__free_hook` |
|  | [lostmemory](<nahamconctf/2025/lostmemory>) | pwn | use after free, tcache poisoning, GOT overwrite, format string |
|  | [thejumps](<nahamconctf/2025/thejumps>) | pwn | Linux kernel, stack overflow, ret2shellcode, canary leak |
| picoCTF | [handoff](<picoctf/2025/handoff>) | pwn | stack overflow, shellcode, call rax gadget |
| PwnMe CTF Quals | [compress](<pwnme/2025/compress>) | pwn | off-by-one null byte, fake chunk on the stack, unsorted bin, ROP |
|  | [got](<pwnme/2025/got>) | pwn | negative array index, GOT overwrite |
| Qiangwang Mimic Defense CTF | [babystack](<mimic/2025/babystack>) | pwn | stack overflow, variable overwrite |
|  | [stack](<mimic/2025/stack>) | pwn | stack overflow, stack leak, ROP with mprotect, seccomp |
| Securinets CTF Quals | [spellmanager](<securinets/2025/spellmanager>) | pwn | use after free, fastbin poisoning, tcache poisoning, environ leak |
|  | [zip](<securinets/2025/zip>) | pwn | stack overflow, partial return address overwrite, ret2win |
| SekaiCTF | [outdated](<sekaictf/2025/outdated>) | pwn | MIPS, out-of-bounds write, global pointer overwrite |
|  | [speedpwn2](<sekaictf/2025/speedpwn2>) | pwn | out-of-bounds write, tcache poisoning, top chunk overwrite, GOT overwrite |
| smileyCTF | [babyrop](<smileyctf/2025/babyrop>) | pwn | stack overflow, stack pivot, ROP, function pointer overwrite |
| Srdnlen CTF Quals | [snowstorm](<srdnlen/2025/snowstorm>) | pwn | strtol base 0, stack overflow, stack pivot, ROP |
| UIUCTF | [babykernel](<uiuctf/2025/babykernel>) | pwn | Linux kernel, use after free, tty_struct, stack pivot, ROP |
|  | [doremi](<uiuctf/2025/doremi>) | pwn | double free, mimalloc metadata, FILE struct overwrite |
|  | [qas](<uiuctf/2025/qas>) | pwn | scanf type mismatch, struct field overwrite |
| UofTCTF | [babypwn](<uoftctf/2025/babypwn>) | pwn | stack overflow, ret2win |
|  | [babypwn2](<uoftctf/2025/babypwn2>) | pwn | stack overflow, shellcode, stack address leak |
|  | [bookeditor](<uoftctf/2025/bookeditor>) | pwn | unchecked malloc, arbitrary write, exit handler overwrite |
|  | [countingsort](<uoftctf/2025/countingsort>) | pwn | signed char index, stack leak, one_gadget |
|  | [echo](<uoftctf/2025/echo>) | pwn | format string, partial pointer overwrite, GOT overwrite |
| UTCTF | [retire](<utctf/2025/retire>) | pwn | stack overflow, format string, shellcode |
|  | [tictac](<utctf/2025/tictac>) | pwn | stack overflow, local variable overwrite |
| WHY2025 CTF | [oldmeme](<whyctf/2025/oldmeme>) | pwn | stack overflow, ret2win |

## 2024

| Event | Challenge | Category | Topics |
|---|---|---|---|
| 0CTF | [ipmanagement](<0ctf/2024/ipmanagement>) | pwn | out-of-bounds bit write, tcache poisoning, libc GOT overwrite, stack pivot |
| 1337UP LIVE CTF | [babykernel](<1337/2024/babykernel>) | pwn | Linux kernel, stack leak, stack overflow, ret2usr |
|  | [floormatmegasale](<1337/2024/floormatmegasale>) | pwn | format string, variable overwrite |
|  | [notepad](<1337/2024/notepad>) | pwn | heap, use after free, tcache poisoning |
|  | [notepad2](<1337/2024/notepad2>) | pwn | format string on the heap, GOT overwrite |
|  | [retro2win](<1337/2024/retro2win>) | pwn | stack overflow, ret2win |
|  | [slotmachine1](<1337/2024/slotmachine1>) | misc | predictable random numbers |
|  | [slotmachine2](<1337/2024/slotmachine2>) | pwn | stack overflow, variable overwrite |
|  | [uap](<1337/2024/uap>) | pwn | heap, use after free, function pointer overwrite |
|  | [bugsquash1](<1337/2024/bugsquash1>) (no solve script) | reversing | Unity game, .NET, AES |
| AKASEC CTF | [badtrip](<akasec/2024/badtrip>) | pwn | shellcode, byte filter bypass, thread-local storage |
|  | [goodtrip](<akasec/2024/goodtrip>) | pwn | shellcode, byte filter bypass, GOT |
|  | [rev-grip](<akasec/2024/rev-grip>) | reversing | anti-debugging, packed code, XOR |
|  | [rev-paranoia](<akasec/2024/rev-paranoia>) | reversing | weak PRNG seed, XOR stream |
|  | [warmup](<akasec/2024/warmup>) | pwn | stack overflow, stack pivot, ROP |
|  | [yapping](<akasec/2024/yapping>) | pwn | stack overflow, loop counter overwrite, frame pointer control |
| AlpacaHack Round 6 (Pwn) | [catcpy](<alpacactf/2024/catcpy>) | pwn | stack overflow, ret2win |
|  | [inbound](<alpacactf/2024/inbound>) | pwn | negative array index, GOT overwrite |
|  | [wall](<alpacactf/2024/wall>) | pwn | off-by-one null byte, stack pivot, GOT overwrite |
|  | [ideabook](<alpacactf/2024/ideabook>) (unfinished) | pwn | heap, out-of-bounds index, heap overflow |
| corCTF | [formatstring](<corctf/2024/formatstring>) | pwn | format string, uninitialized stack memory, libc leak |
| CrewCTF | [pacipac](<crewctf/2024/pacipac>) | pwn | negative array index, arbitrary free, tcache poisoning, pointer authentication |
|  | [ulele](<crewctf/2024/ulele>) | pwn | integer truncation, use after free, tcache poisoning, ROP |
| CSAW CTF Quals | [golf](<csawctf/2024/golf>) | pwn | format string, PIE leak |
|  | [vip](<csawctf/2024/vip>) | pwn | format string, PIE leak, command whitelist bypass |
| Cyber Jawara International | [backdoored_kernel](<cyberjawara/2024/backdoored_kernel>) | pwn | Linux kernel, /dev/mem, physical memory |
| CyberSpace CTF | [ticketbotv2](<cyberspacectf/2024/ticketbotv2>) | pwn | out-of-bounds write, format string, canary leak, one_gadget |
| DDC Quals | [chained](<ddc/2024/chained>) | pwn | format string, canary leak, stack overflow, ret2win |
|  | [overflow](<ddc/2024/overflow>) | pwn | stack overflow, ret2win |
| DDC Quarter-final | [genie](<ddc/2024/genie>) | pwn | heap overflow, tcache reuse |
|  | [stone](<ddc/2024/stone>) | pwn | format string, global variable overwrite |
| DeadSec CTF | [cpp_calculator](<deadsecctf/2024/cpp_calculator>) | pwn | division by zero, integer overflow, stack overflow, ret2win |
| DownUnderCTF | [sheep](<downunder/2024/sheep>) | pwn | out-of-bounds index, tcache poisoning, unsorted bin leak, function pointer overwrite |
| GlacierCTF | [letterbox](<glacierctf/2024/letterbox>) | pwn, web | use after free, filter bypass, server-side template injection |
|  | [genieinaelf](<glacierctf/2024/genieinaelf>) (unfinished) | pwn | arbitrary byte write, /proc/self/mem |
| Hack The Vote | [commaclub](<hackthevote/2024/commaclub>) | pwn | one-byte overflow, function pointer overwrite |
|  | [commaclubrevenge](<hackthevote/2024/commaclubrevenge>) | pwn | one-byte overflow, function pointer overwrite |
| hack.lu CTF | [gymnotes](<hacklu/2024/gymnotes>) | pwn | integer truncation, heap overflow, function pointer overwrite, shellcode |
| HITCON CTF Quals | [setjmp](<hitcon/2024/setjmp>) | pwn | use after free, tcache double free, `__free_hook` |
| HKCERT CTF | [blackc2](<hkcertctf/2024/blackc2>) | pwn | thread stack overflow, canary overwrite in thread-local storage, ROP, seccomp |
|  | [flipper](<hkcertctf/2024/flipper>) | pwn | Linux kernel, arbitrary bit flip, modprobe_path |
|  | [postfix](<hkcertctf/2024/postfix>) | pwn | stack underflow, GOT overwrite without a leak |
|  | [shellcode3](<hkcertctf/2024/shellcode3>) | pwn | shellcode, byte filter bypass, thread-local storage |
|  | [shellcode3revenge](<hkcertctf/2024/shellcode3revenge>) | pwn | shellcode, byte filter bypass, thread-local storage |
| ImaginaryCTF | [bopity](<imaginaryctf/2024/bopity>) | pwn | stack pivot, SROP, GOT overwrite |
|  | [fermat](<imaginaryctf/2024/fermat>) | pwn | format string, partial return address overwrite, one_gadget |
|  | [ictf_band](<imaginaryctf/2024/ictf_band>) | pwn | stack overflow, stack data leak, one_gadget |
|  | [imgstore](<imaginaryctf/2024/imgstore>) | pwn | format string, return address overwrite, one_gadget |
|  | [onewrite](<imaginaryctf/2024/onewrite>) | pwn | arbitrary write, libc GOT, pointer guard, exit handlers |
|  | [ropity](<imaginaryctf/2024/ropity>) | pwn | stack overflow, stack pivot, GOT overwrite |
| ISITDTU CTF Quals | [shellcode1](<isitdtu/2024/shellcode1>) | pwn | shellcode, seccomp denylist, `openat2` |
| L4ugh CTF | [wannaplaygame](<l4ughctf/2024/wannaplaygame>) | pwn | negative array index, call through the GOT, memory leak |
| LakeCTF Quals | [bankplusplus](<lakectf/2024/bankplusplus>) | pwn | heap overflow, type confusion, fake vtable |
| M\*CTF Quals | [oneshot](<mctf/2024/oneshot>) | pwn | arbitrary write, return address overwrite, ROP with `gets` |
|  | [vds](<mctf/2024/vds>) | pwn | shellcode, seccomp blacklist bypass, `openat2` |
|  | [Achilles](<mctf/2024/Achilles>) (no solve script) | python jail | `eval`, Unicode identifiers |
|  | [jitinator](<mctf/2024/jitinator>) (no solve script) | pwn | JIT compiler, code generation bugs, RWX memory |
| OSCTF | [buffer_buffet](<osctf/2024/buffer_buffet>) | pwn | stack overflow, ret2win |
|  | [byte_breakup](<osctf/2024/byte_breakup>) | pwn | stack overflow, ROP |
|  | [leaky_pipes](<osctf/2024/leaky_pipes>) | pwn | format string, stack leak |
| PatriotCTF | [navigator](<patriotctf/2024/navigator>) | pwn | out-of-bounds read, out-of-bounds write, ret2libc |
|  | [shellcrunch](<patriotctf/2024/shellcrunch>) | pwn | shellcode, byte filter, two-stage shellcode |
|  | [shrimple](<patriotctf/2024/shrimple>) | pwn | stack overflow, strncat, ret2win |
| PTITCTF | [pwn1](<ptitctf/2024/pwn1>) | pwn | global buffer overflow, function pointer overwrite |
|  | [pwn2](<ptitctf/2024/pwn2>) | pwn | global buffer overflow, shellcode |
|  | [pwn3](<ptitctf/2024/pwn3>) | pwn | format string, GOT overwrite, stack overflow, one_gadget |
|  | [pwn4](<ptitctf/2024/pwn4>) | pwn | heap overflow, unsafe unlink, stack pivot, one_gadget |
|  | [pwn5](<ptitctf/2024/pwn5>) | pwn | use after free, tcache poisoning, pointer guard, exit handlers |
| SekaiCTF | [speedpwn](<sekaictf/2024/speedpwn>) | pwn | uninitialized variable, out-of-bounds write, fake FILE, GOT overwrite |
| SunshineCTF | [adventure](<sunshinectf/2024/adventure>) | pwn | out-of-bounds write, libc leak, ret2libc |
|  | [flag-shop](<sunshinectf/2024/flag-shop>) | pwn | stack overflow, format string |
| TFC CTF | [thebypass](<tfcctf/2024/thebypass>) | pwn | stack overflow in a thread, TLS canary overwrite, one_gadget |
| UIUCTF | [pwnymalloc](<uiuctf/2024/pwnymalloc>) | pwn | custom heap allocator, fake chunk, overlapping chunks |
|  | [rusty_pointer](<uiuctf/2024/rusty_pointer>) | pwn | Rust, use after free, tcache poisoning, `__free_hook` |
|  | [syscall](<uiuctf/2024/syscall>) | pwn | shellcode, seccomp filter bypass |
|  | [backup_power](<uiuctf/2024/backup_power(not solved yet)>) (unfinished) | pwn | MIPS, stack overflow, return address check |
| WannaGame Championship | [ll](<wannagame/2024/ll>) | pwn | uninitialized pointer, use after free, tcache poisoning, exit handlers |
|  | [profcom](<wannagame/2024/profcom>) | pwn | shellcode, seccomp denylist, thread-local storage |
