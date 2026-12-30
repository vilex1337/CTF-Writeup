# nulle

**DefCamp CTF Quals, 2025** · pwn · function pointer overwrite, controlled argument

Protections: Partial RELRO, no canary, NX, no PIE, stripped

## Challenge
The program prints a short message from a global buffer, reads up to 0x100 bytes into the same buffer, and
passes it to another function. The binary also has an unused function that calls `system` with its argument.

## Bug
The called function treats the buffer as an object that starts with a function pointer:

```c
read(0, buf, 0x100);
call_object(buf);

void call_object(void (**obj)(char *)) {
    (*obj)((char *)(obj + 1));     // function: first 8 bytes, argument: pointer to the rest
}
```

The input was just read into this buffer, so it controls both the function and its argument.

## Exploit
1. Send 0x4011ba as the first 8 bytes. This is the unused function at 0x4011b6, without its leading `endbr64`.
2. Append `/bin/sh` and a zero byte. The program passes a pointer to this text, so `system("/bin/sh")` runs.

## Run it
`python3 solve.py` runs the exploit against the local binary.
