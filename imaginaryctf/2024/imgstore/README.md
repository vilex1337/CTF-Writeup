# imgstore

**ImaginaryCTF, 2024** · pwn · format string, return address overwrite, one_gadget

Protections: Full RELRO, canary, NX, PIE

## Challenge
A stripped bookstore program: list books, buy, sell, exit. "Sell Book" asks for a title, says the shop already
has it, and offers another try. The libc is Ubuntu glibc 2.31.

## Bug
The sell handler prints the title as a format string, inside a loop (decompiled):

```c
do {
  fgets(title, 50, stdin);
  printf("Book title --> ");
  printf(title);                  // format string
  ...
  scanf("%1c", &again);
} while (again == 'y');
```

Answering `y` gives as many format strings as needed before the function returns.

## Exploit
1. `|%25$p||%15$p|` leaks two values: the return address of `main` inside `__libc_start_main`
   (libc + 0x24083), and a stack pointer. The return address of the handler is stored 0x18 bytes below that
   pointer.
2. Answer `y` and send `%<value>c%10$hn`, padded to 16 bytes and followed by an address. That address is then
   argument 10, and `%hn` writes 2 bytes to it. Three rounds write the low 6 bytes of a one_gadget
   (libc + 0xe3b01) over the return address.
3. A fourth round starts with `%9$hn`. Nothing is printed before it, so it writes zero to the top 2 bytes.
4. Answer `n`. The handler returns into the one_gadget. The canary is still intact, because each write goes
   straight to the return address.

## Run it
`python3 solve.py run` gives a shell with the local `imgstore`. About 1 run in 14 fails: if a stack
address contains a newline byte, `fgets` stops there. Run it again.
