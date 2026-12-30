#include "heap.h"
#include <linux/kernel.h>     // Contains types, macros, and functions for the kernel
#include <linux/init.h>   
#include <linux/fs.h>


#define SIZEX 0x40000

Heap* procr_heap = NULL; //heap is here

static void heap_init(void) {
  pr_info("AMOGUS\n");
  procr_heap = kmalloc(sizeof(Heap),GFP_KERNEL);
  memset(procr_heap,0,sizeof(Heap));
  procr_heap->topchunk = kmalloc(SIZEX,GFP_KERNEL);
  procr_heap->base = procr_heap->topchunk;
}

static size_t align_10(size_t size) {
  size_t new_size = size;
  if( new_size % 0x10 != 0)
    new_size += 0x10 - (new_size % 0x10);
  return new_size;
}

extern void* procr_malloc(size_t size) {
  void* addr = NULL;
  if(!procr_heap)
    heap_init();
  if(size > 0x500) {
    pr_err("Procrastinator: Size is too big.\n");
    return NULL;
  }
  size+=0x10;
  size = align_10(size);
  bin target = procr_heap->bins[size % 0x10];
  if(!target.size) {
    if(procr_heap->topchunk - procr_heap->base + size >= SIZEX) {
      pr_err("Out of memory...");
      return NULL;
    }
    addr = procr_heap->topchunk;
    procr_heap->topchunk = procr_heap->topchunk + size;
    ((chunk*)addr)->size = size;
    addr += 0x10;
    return addr;
  }
  else {
    bin* target = &procr_heap->bins[size % 0x10];
    addr  = target->head;
    target->head = target->head->next;
    target->size--;
    return addr;
  }
  return NULL;
}
extern void procr_free(void* ptr) {
  // just put address into bin
  if(!ptr) {
    pr_err("Procrastinator: failed to free chunk.");
    return;
  }
  size_t size = ((chunk*)(ptr-0x10))->size;
  bin* target = &procr_heap->bins[size % 0x10];
  chunk* tmp = target->head;
  ((chunk*)ptr)->next = tmp;
  target->head = (chunk*)ptr;
  target->size++;
}

