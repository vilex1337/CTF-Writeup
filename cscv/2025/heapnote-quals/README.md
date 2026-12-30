# heapnote-quals

**CSCV Quals, 2025** · pwn · heap overflow, top chunk corruption, forged list node, exit handler overwrite

Protections: Partial RELRO, canary, NX, no PIE (glibc 2.39)

## Challenge
A menu that creates, reads and writes notes. There is no delete option. Every note is a `malloc(0x30)` block
in a linked list: a 4-byte index at offset 0, the `next` pointer at offset 8 and the text at offset 0x10.

## Bug
`write_note` searches the list for the index and then calls `gets(note + 0x10)`. `gets` has no length limit,
so the text can overflow into everything behind the note.

## Exploit
1. Overflow note 0 and set the size of the top chunk to 0xd30, so that it ends on a page boundary.
2. Send 0xe00 digits to the menu. `scanf("%d")` collects them in a heap buffer that grows to 0x1000 bytes. The
   small top chunk has no room for this, so malloc extends the heap and frees the old top.
3. Create two notes from the freed memory. The text of note 1 still holds an old heap pointer of malloc.
4. Overflow note 0 again to replace the `next` pointer of note 1. The search only compares 4 bytes, so every
   address that starts with a known number works as a note, with its text at address + 0x10. The size field of
   the remaining free chunk (0xc91) is such a number. The text is then its `bk` pointer, a libc address.
5. The next two targets start with 0, so note 0 must lose its index 0. The first size field of the heap
   (0x291) works as a note too. A write from there reaches note 0 and changes its index to 0xdeadbeef.
6. Set the pointer guard in the TLS block (libc - 0x2890) to 0. Stored function pointers are then only rotated
   left by 0x11 bits and no longer secret. Write one entry to `initial`, the list of exit handlers (libc +
   0x204fc0): type 4 (`ef_cxa`), the rotated address of `system` and the address of "/bin/sh".
7. Menu option 4 calls `exit`, which runs this entry.

## Run it
Step 6 needs the TLS block right below libc. On a normal disk this is no longer true since Linux 5.18, so
start the exploit from the root of the repo with `./run_local.sh cscv/2025/heapnote-quals`.

Press Enter at each pause and type `4` at the end. 93 of 100 local runs worked. It fails when an address
contains a newline byte (`gets` stops there) or a leak contains a zero byte (`puts` stops there).
