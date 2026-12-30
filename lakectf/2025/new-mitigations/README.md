# new-mitigations

**LakeCTF Quals, 2025** · pwn · use after free, tcache poisoning, FSOP

Protections: Full RELRO, canary, NX, PIE (glibc 2.42)

## Challenge
A heap menu with two slots: allocate a chunk of any size, view it, free it or edit it. A counter allows nine
operations. After that, the next menu choice fails an `assert`.

## Bug
`del` frees a chunk but keeps the pointer in the table, so `view` and `edit` still work on freed memory:

```c
index = get_index();
free(chunks[index]);          // chunks[index] is not cleared
```

## Exploit
1. Allocate 0x480 bytes in slot 1 and 0x408 bytes in slot 0. Free slot 0 and view it. It is alone in its
   tcache bin, so the stored `next` pointer is only the key: the chunk address shifted right by 12.
2. Free slot 1 and view it. It is too large for the tcache and goes to the unsorted bin: a libc leak.
3. Edit slot 0 and set `next` to `stderr` in libc, encoded with the key. The next allocation of 0x408 bytes
   returns the old chunk, which is filled with the address of `system`. The one after it returns `stderr`. One
   free is enough: glibc 2.42 only checks that the bin has an entry, 2.41 also checks its counter.
4. Write a fake FILE over `stderr`. Its `_wide_data` points to `stderr` itself, so this input also points the
   wide vtable to the chunk full of `system`. The normal vtable is `_IO_wfile_jumps - 0x18`: libc accepts it,
   but every call lands three entries earlier. The wide buffer looks as if output were pending.
5. All nine operations are used. The next choice fails the `assert`, which calls `fflush(stderr)`. With the
   shift, this calls `_IO_wfile_seekoff`, then `_IO_switch_to_wget_mode`, and finally `system(stderr)` through
   the fake wide vtable. The FILE starts with its flags and then `;sh;`, so `system` starts a shell.

## Run it
`python3 solve.py` runs the exploit against the local binary. 235 of 240 local runs worked. In the others, the
libc address behind `;sh;` was a syntax error for the shell, for example because of a quote.
