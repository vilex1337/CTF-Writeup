# merger

**KalmarCTF, 2025** · pwn · double free, overlapping chunks, tcache poisoning, exit handlers

Protections: Full RELRO, canary, NX, PIE (glibc 2.39)

## Challenge
A heap menu with 32 slots: add a string of up to 254 bytes, drop it, show it, or merge two. `merge` appends
string `src` to string `dst` and frees `src`.

## Bug
`merge` accepts the same slot twice. If `realloc` has to move the string, it frees the old chunk. `strncat`
then reads the freed chunk, and `free(src)` frees it a second time:

```c
dst = realloc(dst, strlen(dst) + strlen(src) + 1);
strncat(dst, src, strlen(src));
printf("Merged: %s\n", dst);
free(src);
```

## Exploit
1. Fill the 0xe0 tcache bin and leave one free place in the 0x100 bin. Then merge chunk A, size 0xe0, with
   itself. `realloc` frees A into the unsorted bin, where it joins a free 0x20 chunk and grows to 0x100.
   `strncat` copies the libc pointer that is now in A to the output.
2. `free(src)` sees size 0x100 and puts A into that tcache bin too. The first free did not use the tcache, so
   A has no tcache key and the double free is not noticed.
3. Allocate A from the tcache and repair its unsorted bin pointers. The next 0x28 bytes are cut from the same
   place, so two slots point to A. Free one and show the other to leak the address of A shifted right by 12.
4. Merge the remaining slot with another string. A grows in place to 0x100 and the text overwrites its tcache
   key, so A can be freed again. It is now in the 0x30 and in the 0x100 bin.
5. Take A from the 0x30 bin and write the encoded address of the tcache struct into it. The second allocation
   from the 0x100 bin returns this struct. Point one bin to the pointer guard (libc - 0x2890) and another one
   to `initial`, the list of exit handlers (libc + 0x204fc0).
6. Set the pointer guard to 0 and register `system("/bin/sh")` as the only exit handler. With a guard of 0,
   its address only has to be rotated left by 17 bits. An invalid index makes the program call `exit`.

## Run it
Step 5 needs thread-local storage right below libc. On a normal disk this is no longer true since Linux 5.18,
so start the exploit from the root of the repo with `./run_local.sh kalmar/2025/merger`.

28 of 30 local runs worked. The others fail because an address contains a zero byte, which cuts a leak short,
or a newline byte, where `fgets` stops.
