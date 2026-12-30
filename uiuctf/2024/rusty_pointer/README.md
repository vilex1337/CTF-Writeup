# rusty_pointer

**UIUCTF, 2024** · pwn · Rust, use after free, tcache poisoning, `__free_hook`

Protections: Full RELRO, no canary, NX, PIE (glibc 2.31)

## Challenge
A Rust program (`main.rs`) that creates, reads, edits and deletes "rules" and "notes". Both are 64-byte heap
buffers. The option "Make a Law" prints the first 16 bytes of a 2000-byte buffer. The goal is a shell.

## Bug
`get_ptr` returns a reference with any lifetime the caller wants, and the compiler accepts it without
`unsafe`. So `get_rule` can return a reference to a `Box` that is freed when the function ends:

```rust
fn get_rule() -> &'static mut [u8; LEN] {
    let mut buffer = Box::new([0; LEN]);
    return get_ptr(&mut buffer);          // buffer is dropped here
}
```

Every rule is a dangling pointer to a freed 0x50 chunk. `get_law` does the same with the 2000-byte buffer.

## Exploit
1. "Make a Law" reads from a freed chunk that is too big for the tcache, so it prints two pointers into
   `main_arena`. The libc base is this value - 0x1ecbe0.
2. Create a rule, then a note. The note gets the chunk that the rule has just freed, so both point to the same
   memory. The script makes six of these pairs.
3. Delete notes 4, 3, 2 and 1. Their chunks go to the tcache, and rule 1 still points to the first one in the
   list.
4. Read rule 1 to save the tcache key, then edit it: `next` = `__free_hook`, same key. In glibc 2.31 the
   `next` pointer is stored without any protection.
5. Create two notes. The second one is at `__free_hook`. Write the address of `system` into it.
6. Write `/bin/sh` into note 0 and delete it: `free(note)` now runs `system("/bin/sh")`. Other buffers freed
   on the way are also passed to `system`, which only prints some "command not found" errors.

## Run it
`python3 solve.py run` gives a shell with the local `rusty_ptrs_patched`. If the loader rejects the
`libdl.so.2` of your system, an empty one is enough, because the binary uses nothing from it:
`gcc -shared -nostdlib -Wl,-soname,libdl.so.2 -x c /dev/null -o libdl.so.2`

Vietnamese version: [writeup/writeup.md](writeup/writeup.md)
