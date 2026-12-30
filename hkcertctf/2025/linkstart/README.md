# linkstart

**HKCERT CTF, 2025** · pwn · negative array index, missing string terminator

Protections: Partial RELRO, canary, NX, no PIE

## Challenge
A small fighting game. The hero attacks four hosts, one after the other, and can choose between four "methods"
with different attack and defense values. After the last win, the program asks for a name and says goodbye.

## Bug
The method number has no lower limit, and the name has no terminator:

```c
if (n <= 3)                               // "change methods"
  hero->method = g_hero_kill_type[n];     // n can be negative

char name[64], flag[104];                 // after the last win, flag is right behind name
read(0, name, 0x40);
read(open("/flag", 0), flag, 0x64);
printf("... I will remember you, %s", name);
```

## Exploit
1. Choose method -0x58. This is 0x2c0 bytes before the table, in the `.dynamic` section, where the binary keeps
   the address of its GOT. So the GOT is used as a method: attack is 0x404e08 (the first GOT entry) and defense
   is 0.
2. Attack, and answer 0 to "use hiden methods?". The attack value is so high that one hit wins, and the hero
   survives the one hit from the host. Repeat this for all four hosts.
3. Send a name of exactly 64 bytes. `printf` finds no zero byte behind it and prints the flag too.

## Run it
The program opens `/flag`, so copy `flag` there first, then run `python3 solve.py`.
