# abyssal-descent

**Cyber League Major, 2026** · pwn · use after free, vtable overwrite, ROP under seccomp

Protections: Full RELRO, canary, NX, PIE

Not solved during the contest. The exploit was tested on a local copy.

## Challenge
A submarine console (glibc 2.39) with two heap objects: a sonar with a growing array of pings, and a pressure
sensor. A seccomp filter kills `execve`, `execveat`, `fork` and `vfork`, so the exploit has to open, read and
print the flag file itself.

## Bug
"Enable real-time sonar feed" saves a second pointer to the ping array, and "Query echo" and "Correct echo"
read and write its 8-byte entries. When the array is full, recording a ping moves it with `realloc` but does
not update this pointer, so both options then work on freed memory:

```c
realtime_feed = sonar->pings;                       // enable_realtime
sonar->pings = realloc(sonar->pings, 16 * cap);     // sonar_add_ping: the old array is freed
```

## Exploit
1. Libc leak: fill a sonar that has room for 256 pings, enable the feed and record one more. The old array is
   0x800 bytes, too large for the tcache, so it goes to the unsorted bin. The new ping takes its first 0x20
   bytes, and entry 4 is now the `fd` pointer of the remaining free chunk, `main_arena+96`.
2. PIE leak: repeat this with room for 8 pings. The ping array and the array of ping sizes are now small
   enough for the tcache. A 0x48-byte ping takes the freed sizes array, and the pressure sensor
   (`malloc(0x40)`) gets the freed ping array. Entry 0 of the feed is now the sensor's vtable pointer.
3. Replace that pointer with the address of the global buffer that "Run pressure diagnostic" fills with up to
   0x400 bytes. The diagnostic then calls `vtable[2](pressure, buf, length)` in a new thread, so the input is
   the fake vtable and the function argument at the same time.
4. Set `vtable[2]` to `hw_cal_v1`, which nothing else in the program uses. It copies `length` bytes into a
   64-byte stack buffer without a canary. The return address is at offset 72.
5. The ROP chain calls `open`, `read` and `write` from libc, with `pop` gadgets from the binary.

## Run it
The `ld-linux-x86-64.so.2` in this folder comes from the `brewstar-firmware` handout (same glibc,
2.39-0ubuntu8.8). A local run prints `./flag.txt`, so create one first.

```sh
patchelf --set-interpreter ./ld-linux-x86-64.so.2 --set-rpath . --output chall_patched chall
python3 solve.py              # local, or: python3 solve.py HOST PORT (reads /flag)
```
