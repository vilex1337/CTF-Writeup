#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_LEN 10

size_t array[MAX_LEN];

void win(void) {
  puts("Congratulations!");
  system("/bin/sh");
}

size_t as_unsigned(const char *buf) {
  size_t i = 0, v = 0;
  while (1) {
    if (buf[i] == '\n') break;
    if (buf[i] < '0' || buf[i] > '9') goto err;
    v = v * 10 + (buf[i++] - '0');
  }
  return v;

 err:
  fputs("[-] Invalid input\n", stderr);
  exit(1);
}

size_t get_value() {
  char buf[0x20];
  if (fgets(buf, sizeof(buf), stdin) == NULL) {
    fputs("[-] I/O Error\n", stderr);
    exit(1);
  }
  return as_unsigned(buf);
}

int main() {
  setbuf(stdin, NULL);
  setbuf(stdout, NULL);
  setbuf(stderr, NULL);

  while (1) {
    printf("Index: ");
    ssize_t i = get_value();
    if (i >= MAX_LEN) {
      fputs("[-] Out-of-bounds index\n", stderr);
      exit(1);
    }

    printf("Value: ");
    array[i] = get_value();
  }
}
