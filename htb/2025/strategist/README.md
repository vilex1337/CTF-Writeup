# strategist

**HTB Cyber Apocalypse, 2025** · pwn · off-by-one, overlapping chunks, tcache poisoning, `__free_hook`

Protections: Full RELRO, canary, NX, PIE (glibc 2.27)

## Challenge
A menu to create, show, edit and delete up to 100 "plans". Every plan is a heap buffer with a chosen size.

## Bug
"Edit" uses the length of the old text as the limit for the new one:

```c
len = strlen(plan[i]);
read(0, plan[i], len);
```

"Create" adds no terminating zero. If a plan of 0x18 bytes is full, the next byte in memory is the size of the
next chunk, so `strlen` counts it too and "edit" can change it.

## Exploit
1. Libc leak: delete a plan of 0x448 bytes, which is too big for the tcache, and create it again with one
   byte. "Show" prints the rest of the old pointer into `main_arena`.
2. The first plans are the chunks A and B (size 0x20), then C and D (size 0x220). Delete B, fill A completely,
   and edit A with one extra byte: the size of B changes from 0x21 to 0xf1.
3. Get B back and delete it again. Now `free` puts it into the tcache list for size 0xf0.
4. Delete D and C, so that C is first in the list for size 0x220. Then create a plan of 0xe8 bytes. It is
   placed at B and reaches into C. Write `/bin/sh` at its start and `__free_hook` over the `next` pointer of
   C.
5. Create two plans of 0x218 bytes. The second one is at `__free_hook`. Write the address of `system` into it.
6. Delete the plan at B. `free(plan)` now runs `system("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary. 397 of 400 local runs worked. In the others the
leaked pointer had a zero byte, where `%s` stops.
