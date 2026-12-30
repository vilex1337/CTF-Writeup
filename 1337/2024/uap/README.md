# uap

**1337UP LIVE CTF, 2024** · pwn · heap, use after free, function pointer overwrite

Protections: Partial RELRO, canary, NX, no PIE · glibc 2.23

## Challenge
A drone control program: deploy a drone, retire it, start its route or enter route data.
`print_drone_manual()` prints `drone_manual.txt`, which contains the flag, but nothing calls it.

## Bug
A drone is a 0x20-byte heap object with two function pointers. Retiring it frees the object, but the pointer in
`fleet[]` stays:

```c
struct Drone { int id; char *status; void (*start_route)(Drone *); void (*end_route)(Drone *); };

fleet[id - 1]->end_route(fleet[id - 1]);      // end_route() calls free(d)
                                              // fleet[id - 1] is not set to NULL
```

`start_drone_route()` only checks the ID range and that the pointer is not NULL, so a retired drone is accepted.

## Exploit
1. Deploy drone 1 and retire it. `fleet[0]` now points to a freed chunk.
2. Enter route data. The program allocates 0x20 bytes for it, the same size as a drone, so `malloc` returns the
   same chunk.
3. The route data is the address of `print_drone_manual` (`0x400836`, no PIE) three times. The third copy is at
   offset 0x10, where `start_route` is stored.
4. Start the route of drone 1. The program calls `fleet[0]->start_route`, which now prints the flag.

## Run it
In `challenge/`, `python3 backup.py local` runs the exploit. `solve.py` is only an empty template.
