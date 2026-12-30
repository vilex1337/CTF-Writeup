# letterbox

**GlacierCTF, 2024** · pwn, web · use after free, filter bypass, server-side template injection

Protections (`main`): Full RELRO, canary, NX, PIE

## Challenge
Two programs work together to deliver letters to an admin:

- `mail.sh` serves the C program `main` on port 8081. Users register, log in, write letters, delete them and
  send them all. The source is `main.c` (the binary says "message" where the source says "letter").
- `web.sh` runs `challenge`, a Flask app, on port 1337. A background thread takes the letters from `main` on a
  local port and appends them to `letters.txt`. The admin's `/inbox` page shows the last ten lines.

The flag is stored in the config of the Flask app.

## Bug
The inbox puts the letters into the page source and then renders the result as a template:

```python
html = """... %s ...""" % ''.join([f'...<p>{x}</p>...' for x in letters[-10:]])     # shortened
return render_template_string(html)
```

A letter with the text `{{config}}` would show the flag, but `main` only accepts letters and digits. A second
bug gets around this check. Deleting a letter frees it but keeps the pointer:

```c
free(letters[id]);      // letters[id] is not cleared
```

A `User` (256 bytes) and a `Letter` (264 bytes) both use a 0x110-byte heap chunk, so a new user can get the
memory of a deleted letter.

## Exploit
1. Register, log in, write a letter and delete it. `letters[0]` now points to freed memory.
2. Log out and register a user named `{{config}}`. Names are not checked. The name is the first field of the
   user, so it is now also the text of letter 0.
3. Log in and send all letters. The check only runs when a letter is written, so `{{config}}` goes through.
4. Log in to the web app, where the admin password is hard-coded as `admin`. The inbox shows the config.

## Run it
Start `python3 challenge 1337` (needs Flask and waitress) and run `python3 solve.py local`. The script stops
after the login in step 3. Type `3` to send, then open `http://localhost:1337/` and log in with `admin`.
