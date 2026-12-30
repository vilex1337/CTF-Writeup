# pwn5

**PTITCTF, 2024** · pwn · use after free, tcache poisoning, pointer guard, exit handlers

Protections: Full RELRO, canary, NX, PIE (glibc 2.35)

## Challenge
A note menu with 13 slots: write a note (allocates up to 0x200 bytes), read it, delete it, exit.

## Bug
`delete_note` leaves the pointer in the array, so a freed note can be read and freed again:

```c
free(ptr[index]);           // ptr[index] is not cleared
```

## Exploit
1. Create nine notes of 0x90 bytes and free them from last to first. Seven fill the tcache bin. Notes 1 and 0
   merge into one chunk in the unsorted bin, and reading note 0 prints a libc pointer.
2. Allocate 0x110 bytes from the merged chunk. This covers the header of the old note 1: set its size to 0x111,
   free it and read it. It is alone in its tcache bin, so its mangled `next` is `address >> 12`, the key for later
   pointers.
3. Allocate six notes of 0x90 bytes, so that the first bin has room again. Allocate the 0x111 chunk (0x100 bytes);
   it overlaps note 2. Free note 2, clear its tcache `key`, free it again so that the bin counter is high enough,
   and set its `next`. The second allocation of 0x90 bytes then returns the chosen address.
4. First use: overwrite the pointer guard (`fs:0x30`, at libc - 0x2890) with a known value.
5. Second use: overwrite the exit handler list `initial` (libc + 0x21bf00) with an entry for `system("/bin/sh")`,
   mangled with the known guard. Then choose exit.

## Run it
Step 4 needs thread-local storage right below libc. On a normal disk this is no longer true since Linux 5.18, so
start the exploit from the root of the repo with `./run_local.sh ptitctf/2024/pwn5`.

186 of 200 local runs worked. The others fail when an address contains a zero byte, which cuts a leak short, or a
newline byte, where `fgets` stops.
