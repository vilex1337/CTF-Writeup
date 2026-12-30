// Opens a socket of every family from 3 to 45. For a family that the kernel does not know,
// it runs the program in modprobe_path as root ("modprobe net-pf-N").
#include <stdio.h>
#include <sys/socket.h>

int main(void)
{
    for (int family = 3; family < 46; family++)
        socket(family, SOCK_STREAM, 0);
    puts("triggered");
    return 0;
}
