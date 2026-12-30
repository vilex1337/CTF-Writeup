# bookeditor

**UofTCTF, 2025** · pwn · unchecked malloc, arbitrary write, exit handler overwrite

Protections: Full RELRO, canary, NX, no PIE (glibc 2.39)

## Challenge
The program reads a book of a given length. A menu can edit it from an offset, print it or exit.

## Bug
Neither the length nor the result of `malloc` is checked:

```c
book = malloc(bookSize);                               // bookSize from scanf("%ld")
...
if (offset < bookSize)                                 // unsigned int offset
  read(0, book + offset, -offset + bookSize - 1);
```

For length -1, `malloc` fails and `book` is NULL. The comparison is unsigned, so every offset is allowed. The
offset is then an address below 4 GiB. Without PIE, the `.bss` of the binary is in that range.

## Exploit
1. Enter -1 as length.
2. Edit offset 0x404030, the variable `book`, and set it to 0x404020, where the binary keeps its `stdin`
   pointer. "Read Book" prints that pointer (libc + 0x2038e0).
3. Edit offset 0x10, which is `book` again, and set it to `libc - 0x2890 - 0x404000`. Offset 0x404000 is now
   the pointer guard in the TLS block. With the value 0, function pointers are only rotated left by 0x11 bits.
4. Offset 0x60b850 is `initial`, the list of exit handlers (libc + 0x204fc0). Write one entry: type 4
   (`ef_cxa`), the rotated address of `system` and the address of "/bin/sh".
5. Menu option 3 leaves `main`. The exit handlers run and call `system("/bin/sh")`.

## Run it
Step 3 needs the TLS block right below libc. On a normal disk this is no longer true since Linux 5.18, so
start the exploit from the root of the repo with `./run_local.sh uoftctf/2025/bookeditor`.

Type `3` at the end. 98 of 100 local runs worked. It fails if the leaked address has a zero or newline byte.
