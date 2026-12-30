# brewstar-firmware

**Cyber League Major, 2026** · pwn · heap overflow, tcache poisoning, House of Apple 2

Protections: Full RELRO, canary, NX, PIE

Not solved during the contest. The exploit was tested on a local copy.

## Challenge
A coffee recipe manager (glibc 2.39) with 24 slots. A recipe is `malloc(0x78)`: name at 0x00, profile at 0x20,
pressure at 0x70, temperature at 0x74. There is no win function, so the goal is a shell.

## Bug
"Import roast analysis" reads too much into the profile:

```c
read(0, recipe + 0x20, 0x68);     // ends at 0x88, but the recipe has only 0x78 bytes
```

The last 0x10 bytes land in the next chunk: its size field and the first 8 bytes of its data. When that chunk
is in the tcache, those 8 bytes are its `fd` pointer.

## Exploit
1. Heap leak: change the size of chunk 1 to 0x481, so that it covers chunks 1 to 9, and free it. Allocate
   twice. The second recipe gets the memory of chunk 2, which slot 2 still owns. Free slot 2 and view the new
   recipe. Its name shows the `fd` of a tcache chunk with no successor: `address >> 12` (safe-linking).
2. Libc leak: the rest of the big chunk is still in the unsorted bin, so its `fd` is `main_arena+96`.
   Overwrite the `fd` of a tcache chunk so that `malloc` returns the address 0x20 bytes before this free
   chunk. "View" prints the 0x50-byte profile of that recipe, which now covers the pointer. The tcache head is
   garbage afterwards, but `malloc` ignores it while the count of that bin is zero. So free exactly two chunks
   before each poisoning and take both back.
3. Write a fake `FILE` over six adjacent recipes. `_flags` is `"  sh"`, `_IO_write_ptr` is larger than
   `_IO_write_base`, `vtable` is `_IO_wfile_jumps`, and `_wide_data` points to a fake structure whose own
   vtable has `system` in the `__doallocate` slot. glibc checks the address of the first vtable only.
4. Poison the tcache again so that `malloc` returns `_IO_list_all`, and store the address of the fake `FILE`
   there as a recipe name.
5. Choose "Disconnect". `main` returns and `exit` flushes all files: `_IO_flush_all`, `_IO_wfile_overflow`,
   `_IO_wdoallocbuf`, and then `system(fp)`, where `fp` starts with `"  sh"`.

## Run it
```sh
patchelf --set-interpreter ./ld-linux-x86-64.so.2 --set-rpath . --output chall_patched chall
python3 solve.py              # local, or: python3 solve.py HOST PORT
```
