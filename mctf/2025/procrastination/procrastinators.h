#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <pthread.h>
#include <syscall.h>
#include <sys/msg.h>
#include <sys/shm.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <linux/capability.h>
#include <linux/types.h>

#define ALLOC 0x1337
#define EDIT 0x1338
#define FREE 0x1339
#define GET 0x1400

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

typedef struct procrastinator_cmd {
  size_t index;
  size_t length;
  char* user_data;
} procrastinator_cmd;

typedef struct entry {
  size_t length;
  char* name;
} entry;