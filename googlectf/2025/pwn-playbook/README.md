# pwn-playbook

**Google CTF Quals, 2025** · pwn · out-of-bounds write, global buffer overflow, command filter bypass

Protections: Partial RELRO, no canary in the program's own code, NX, no PIE, static

## Challenge
A manager for "playbooks", which are written in a small language. `STEP` and `ENDSTEP` can be nested, `note:`
stores a text and `cmd:` stores a command, but only `date`, `sleep 1` and `ls` are allowed. Running a playbook
passes its commands to `system`. All steps are slots in one global array: flags, child ids and a 512-byte text.

## Bug
`new_playbook` keeps the ids of the open steps on the stack, but counts them in a global that is never reset.
After a playbook with 9 open steps, `ENDSTEP` lines in the next one can move `cur` below `ids`:

```c
int line_size = 251;        // on the stack directly before ids[0], so this is ids[-1]
int *cur = ids;             // back to ids[0] on every call
/* STEP */     cur++; if (++nesting_depth > 9) exit(1); *cur = allocate_playbook();
/* ENDSTEP */  cur--; if (--nesting_depth < 0) exit(1);
```

## Exploit
1. Fill slots 1 to 800 with 80 playbooks, so that later ids are large. Add a small playbook (slots 801 and 802)
   and a note `/bin/sh` (slot 803).
2. Delete playbooks 801 and 1 with their steps. Create a playbook with 9 `STEP` and no `ENDSTEP`. It takes slots
   1 to 10 and leaves `nesting_depth` at 9.
3. Create one more playbook, which gets slot 801. Two `ENDSTEP` and one `STEP` write the id of the new step,
   802, into `line_size`, so the limit for `fgets` is now 802 instead of 251.
4. Give this step a note of 0x200 bytes and the byte 0x37. `strcpy` has no limit, so 0x37 becomes the flags of
   slot 803. The bits for "in use" (1) and "command" (2) are set, so `/bin/sh` is now a command that was never
   filtered. Run playbook 803.

## Run it
`python3 solve.py` runs the exploit against the local binary. (`pow_solver.py` is only for the remote server.)
