# genie

**DDC Quarter-final, 2024** · pwn · heap overflow, tcache reuse

Protections: Full RELRO, canary, NX, PIE

## Challenge
A user manager: create, delete, list and exit. A user is a 0x68-byte heap object with a 100-byte name and an
`is_admin` field, which is always set to 0. On exit, the program starts a shell if any user is an admin.

## Bug
The name is read without a length limit, so it can overwrite the heap after the object:

```c
new_user = malloc(0x68);
scanf("%s", new_user->name);       // no length limit
new_user->is_admin = 0;
users[num_users++] = new_user;
```

The program clears `is_admin` of the new user after the read, so the overflow has to reach other users.

## Exploit
1. Create five users. Their chunks are next to each other on the heap.
2. Delete user 0. Its chunk, the lowest one, goes into the tcache.
3. Create a user with a name of 0x500 `a` characters. `malloc` returns the freed chunk, so the name runs over
   the other users and their `is_admin` fields are no longer 0.
4. Choose 4 (exit). `main` finds a user with `is_admin` set and calls `win`, which runs `/bin/sh`.

## Run it
`python3 solve.py` runs the exploit against the local binary.
