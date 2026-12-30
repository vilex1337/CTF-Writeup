# Achilles

**M\*CTF Quals, 2024** · python jail · `eval`, Unicode identifiers

## Challenge
`chall.py` asks for the name of a function and calls it with `eval`. `retreat()` prints a quote. `conquer()`
prints the `FLAG` environment variable, but that name is refused:

```python
if not function.isidentifier():
    sys.exit(f'Invalid identifier: {function!r}')
elif iskeyword(function) or issoftkeyword(function):
    sys.exit(f'Reserved identifier: {function!r}')
elif function == 'conquer':
    sys.exit('Option [conquer] is temporarily unavailable!')
...
eval(f'{function}()', global_variables)
```

`global_variables` holds only the two functions and an empty `__builtins__`. The input must be a single
identifier, so dots, brackets and quotes are not possible.

## Bug
The check compares the raw string, but Python does not use the raw string to look up a name. The parser first
normalizes every identifier with NFKC (PEP 3131). Some Unicode characters are valid in an identifier and
normalize to a plain ASCII letter, for example the full-width `ｃ` (U+FF43).

So a name can be different from `'conquer'` in the comparison and still be `conquer` inside `eval`.

## Status
No solve script was kept for this challenge. This folder only has the challenge source, and the section above
comes from reading it. `FLAG=test python3 chall.py` starts the challenge locally.
