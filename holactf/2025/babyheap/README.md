# babyheap

**HOLACTF, 2025** · pwn · fastbin dup, tcache poisoning, pointer guard, exit handlers

Protections: Full RELRO, canary, NX, PIE (glibc 2.35)

## Challenge
A menu that stores ten books. "Add" allocates a buffer of a chosen size and fills it with `read`, "remove"
frees it, and "show" prints it with `%s`.

## Bug
"Remove" calls `free(book[i].ptr)` without checking the book's `freed` flag and keeps the pointer, so a book
can be freed twice. "Add" writes no terminating zero, so "show" also prints old heap data after the input.

## Exploit
1. Heap leak: free two chunks, get one back and write one byte. "Show" prints the rest of its tcache `next`
   pointer. It is XORed with its own address >> 12, but it points into the same page, so it can be decoded.
2. Libc leak: fill the tcache for size 0xa0 and free one more chunk into the unsorted bin. A 0x28-byte book is
   cut from that chunk and still contains a pointer into `main_arena`.
3. Double free: with the tcache for size 0x80 full, free books 7, 8, 7 into the fastbin. `free` only compares
   a chunk with the one freed right before it.
4. Empty the tcache and allocate again. `malloc` returns chunk 7 and moves the rest of the list (8, then 7
   again) into the tcache. Writing to chunk 7 now changes a `next` pointer in the tcache.
5. Point it at the tcache's own list heads (heap base + 0x120). One write there sets the heads for sizes 0x140
   and 0x150 to the pointer guard (libc - 0x2890) and to `initial`, the exit handler list (libc + 0x21bf00).
   One chunk of each size was freed before, so both lists have a count of 1.
6. Exit handlers are stored XORed with the pointer guard and rotated left by 0x11. Set the guard to 0, then
   write a handler for `system`, only rotated, with `/bin/sh` as its argument. "Exit" runs it.

## Run it
Step 6 needs thread-local storage right below libc. On a normal disk this is no longer true since Linux 5.18,
so start the exploit from the root of the repo with `./run_local.sh holactf/2025/babyheap`.

113 of 120 local runs worked. The others had a zero or newline byte in a leaked pointer.
