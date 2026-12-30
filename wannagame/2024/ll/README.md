# ll

**WannaGame Championship 2024** · pwn · uninitialized pointer, use after free, tcache poisoning, exit handlers

Protections: Full RELRO, canary, NX, PIE (glibc 2.39)

## Challenge
A menu that keeps number arrays in a linked list (add, delete, view, edit) and up to five names in a table
(add, delete). There is no source and no `win` function, so the goal is a shell. A list node is a 0x220-byte
allocation: 64 numbers, then `id` at +0x200, `count` at +0x204 and `next` at +0x208.

## Bug
"Add" clears only the first 0x80 bytes of a new node and never sets its `next` pointer:

```c
node = malloc(0x220);
memset(node, 0, 0x80);
...
last->next = node;        // node->next still has the value from the previous use of the chunk
```

A recycled chunk keeps its old `next`, so a deleted node can stay in the list. Also, `count` is limited to 64
only when a node is added, not when it is viewed or edited.

## Exploit
1. Add nodes 0, 1 and 2, delete 1 and add it again. The list is now 0, 2, 1, but the old `next` of node 1 is
   still node 2. So after node 2 is deleted and freed, it can still be reached through node 1.
2. View node 2. Its first number is now the tcache `next` pointer, which glibc 2.39 stores XORed with
   `address >> 12`. The chunk is alone in its bin, so `next` is 0 and the number is `address >> 12`. This
   gives the heap base.
3. Add a name of the same size. It takes the chunk of node 2 and writes `id` = 0, `count` = 0xff and `next` =
   a fake node inside the name, whose chunk size is 0x461. Two more names behind it make the fake chunk look
   valid to `free`.
4. Delete the fake node. It goes to the unsorted bin, so libc pointers are written inside node 2. Delete the
   real node 0, then view id 0: the program prints 255 numbers from node 2, including a libc pointer.
5. Edit id 0 to write 255 numbers over the chunks that follow, and change the tcache `next` of a freed name. A
   later name is then placed at `fs:0x20`, and its text sets the pointer guard at `fs:0x30` to 0.
6. Do the same again for `initial`, the exit handler list in libc, and write one handler: `system("/bin/sh")`.
   With a pointer guard of 0, the function pointer only has to be rotated left by 17 bits.
7. Ask for name index 6. The program prints `Invalid index` and calls `exit(-1)`, which runs the handler.

## Run it
`python3 solve.py local` gives a shell if the thread block is mapped right below libc, as step 5 expects. A
kernel that aligns libc to 2 MB breaks this distance. There, run it from a tmpfs mounted with `huge=never`
(inside `unshare -Urm` this does not need root).
