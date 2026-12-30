#include <linux/kernel.h>     // Contains types, macros, and functions for the kernel
#include <linux/init.h>   
#include <linux/fs.h>
#ifndef PROCR
#define PROCR


typedef struct chunk {
  size_t padding;
  size_t size;
  struct chunk* next; // data starts here
} chunk;

typedef struct bin {
  size_t size;
  struct chunk* head;
} bin;

typedef struct Heap {
  void * base;
  void* topchunk;
  bin bins[0x60]; //from 0x20 to ...
} Heap;

extern void* procr_malloc(size_t size);
extern void procr_free(void* ptr);
#endif
