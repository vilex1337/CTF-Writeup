# pwnymalloc

**UIUCTF, 2024** · pwn · custom heap allocator, fake chunk, overlapping chunks

Protections: Full RELRO, canary, NX, PIE

## Challenge
A customer service menu on top of a home-made allocator (`alloc.c`). A complaint allocates 0x48 bytes, reads
text, clears it and frees it. A refund request allocates a struct (`status`, `amount` and a 0x80-byte
`reason`) and never frees it. Checking a request whose `status` is 1 prints the flag, but the program only
ever sets `status` to 0.

## Bug
[`pwnyfree`](writeup/image.png) calls `coalesce` to merge a chunk with its free neighbours. The previous chunk
is found through the 8 bytes in front of the current one:

```c
static size_t get_prev_size(chunk_ptr block) {
    btag_t *prev_footer = (btag_t *) ((char *) block - BTAG_SIZE);
    return prev_footer->size;
}
```

Only free chunks have this footer. If the previous chunk is in use, the 8 bytes are user data, here the end of
`reason`. So a request can choose where the allocator looks for the "previous free chunk".

## Exploit
1. Send 22 requests with the same `reason`: a fake free chunk of size 0x50 with its footer, and 0xd0 in the
   last 8 bytes. `fgets` keeps the newline, so these become 0x0ad0. After 10 requests the program prints that
   it is full, but it does not return, so the rest are still allocated.
2. Submit a complaint. Its chunk is right after the last request. On free, the allocator goes back 0xad0 bytes
   and finds zeros inside request 2, which look like a free chunk of size 0. After the merge there is a free
   0x50 chunk at that place, and it overlaps the start of request 3.
3. Submit another complaint. It gets this chunk, and on free it merges with the fake chunk just before it. The
   result is a free chunk of 0xa0 bytes ([`Block size: 160`](writeup/image-3.png)). The script sends a third
   complaint, which leaves the heap as it is.
4. Send one more request. It is placed in the 0xa0 chunk, so its `reason` covers the `status` of request 3.
   Fill it with the 8-byte value 1, repeated.
5. Check request 3 to get the flag.

## Run it
Create a `flag.txt`, then run `python3 solve.py run` to attack the local binary and print it.

Vietnamese version: [writeup/writeup.md](writeup/writeup.md)
