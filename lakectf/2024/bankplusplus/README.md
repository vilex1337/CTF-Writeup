# bankplusplus

**LakeCTF Quals, 2024** · pwn · heap overflow, type confusion, fake vtable

Protections: Full RELRO, canary, NX, PIE (glibc 2.35)

## Challenge
A small shell in C++: `$x=5` sets a variable, `$x` prints it, `$(($a+$b))` calculates, `log` starts a new
command log, and anything else is echoed. Every command is also added to the current log. `win()` prints the
flag, but nothing calls it.

## Bug
A log has room for 10 bytes, but the program only counts commands:

```cpp
char logs[MAX_LOG_SIZE];                   // MAX_LOG_SIZE is 10
void add_cmd_to_log(const char* cmd) { strcat(logs, cmd); }
...
if (log->get_size() >= MAX_LOG_SIZE) {     // number of commands, not bytes
    log->reset_log();
```

`std::cin >> cmd` has no limit either, so a command can be longer than its buffer `char cmd[20]`. This also
overwrites the stack canary, but `main` never returns, so the canary is never checked.

## Exploit
A variable created right after a `log` command sits directly behind that log on the heap, so the overflow
reaches its vtable pointer, then its type, then its value.

1. Heap leak: put the string variable `2` behind a log and fill the log so that the terminating zero of
   `strcat` lands on the type. This turns `STRING` (1) into `LONG` (0), and `$(($2+$x))` prints the address of
   the string as a number.
2. Binary leak: overwrite the value of `2` with the address of variable `x`. The type is now garbage, so the
   calculation fails with "Invalid variable 2: " and prints the memory of `x` as text. That is its vtable
   pointer, and `win` is at a fixed distance from it.
3. Write the address of `win` to a known place on the heap. This is the fake vtable.
4. Start a new log, create variable `3` behind it, and overwrite its vtable pointer with that place.
5. `$3` calls `print()` through the fake vtable, which runs `win()`.

Between the steps, the script sends commands that are just a zero byte. They add no text but still count, so
the log is reset and the next write starts at its beginning.

## Run it
`python3 solve.py local`, then type `$3` for step 5. If your `libstdc++` is too new for the shipped glibc, set
`_path = "./main"` in the script. A run fails if an address contains a zero or whitespace byte: try again.
