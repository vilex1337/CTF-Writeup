# sheep

**DownUnderCTF, 2024** · pwn · out-of-bounds index, tcache poisoning, unsorted bin leak, function pointer overwrite

Protections: Full RELRO, canary, NX, PIE (glibc 2.35)

## Challenge
A farm game. A sheep is a heap struct `{ wps, value, ability_type }`. Upgrade 1 adds 1 to `wps`, upgrade 2
doubles it, selling frees it. Each turn calls `abilities[ability_type](sheep)` for slots below `num_sheep`.

## Bug
A slot number has no lower limit. `game` is on the heap, so `sheep[-69]` is the head pointer of the 0x20 tcache
bin, where sold sheep go. Also, a wrong upgrade type prints an error but is still used:

```c
if (idx >= SHEEP_MAX || game->sheep[idx] == NULL) { ... return; }     // idx < 0 passes
game->wool -= upgrade_type * 10;                                       // a negative type adds wool
```

## Exploit
1. Upgrade sheep 0 with type -100000000 to get enough wool, and sell it. View `sheep[-69]` now, and again after
   selling sheep 1. This gives the safe-linking mask and a heap pointer XORed with it.
2. Upgrades can write any 64-bit value: 64 doublings push out the old one, and adding 1 after a doubling sets a
   bit. Use this on `sheep[-69]` to poison the bin. The second new sheep then lies on `game->sheep[11]` and is
   stored in slot 10, so sheep 10 chooses an address and sheep 11 reads or writes it.
3. Set the tcache counter for 0xe0 chunks to 63, so the bin looks full. Change the size of an old chunk to 0xe1
   and sell it. It goes to the unsorted bin, and its `fd` gives the libc base.
4. Read `environ`, then the return address of `view_sheep` on the stack, for the PIE base.
5. Set `abilities[0]` to `system`, and write `/bin/sh` into the old sheep 2, whose `ability_type` is still 0.
6. Sell sheep 9, so that `num_sheep` is 2, and put the old sheep 2 back into slot 2. The game ignores this slot
   while the pointer is half written. Buying one more sheep makes it call `system("/bin/sh")`.

## Run it
`python3 solve.py` runs the exploit against the local binary. 12 of 24 local runs worked: the `value` added to
`wool` in step 3 is the random tcache key. If `wool` becomes negative, upgrades fail and the script hangs.
