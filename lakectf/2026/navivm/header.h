#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/prctl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define PROG_SIZE 0x1000
#define USER_DISPATCH_SWITCH_SIZE 0x1000
#define MESSAGE_SIZE 0x2000

#define MESSAGE_READY 0x1

#define N_REGS 0x100

typedef enum { IMM = 0, REG = 1, MEM = 2 } operand_type_t;

typedef enum { ADD = 0, SUB = 1, MUL = 2, MOV = 3, BRK = 4, OUT = 5 } opcode_t;

typedef struct {
  size_t ready;
  size_t size;
  char buf[MESSAGE_SIZE];
} message_t;

typedef struct {
  operand_type_t type;
  int32_t value;
} operand_t;

typedef struct {
  opcode_t op;
  operand_t a;
  operand_t b;
} ins_t;

typedef struct {
  int32_t regs[N_REGS];
  size_t data_size;
  char *data;
} state_t;