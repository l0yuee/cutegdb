/* Reads its own code through /proc/self/mem, then another file through the same descriptor. */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    char buffer[64] = {0};
    int mem = open("/proc/self/mem", O_RDONLY);
    lseek(mem, (off_t)main, SEEK_SET);
    if (read(mem, buffer, 16) != 16)
        return 1;
    close(mem);

    int file = open(argv[0], O_RDONLY);
    if (read(file, buffer, 16) != 16)
        return 1;
    printf("same descriptor: %d\n", file == mem);
    printf("ELF magic: %d\n", memcmp(buffer, "\x7f" "ELF", 4) == 0);
    return argc - 1;
}
