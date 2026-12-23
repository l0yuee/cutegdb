/* Prints many lines and an unfinished one, then exits with 3. With "echo", reads a line first. */
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "echo") == 0) {
        struct winsize size = {0};
        ioctl(STDIN_FILENO, TIOCGWINSZ, &size);
        printf("size %dx%d\n", size.ws_col, size.ws_row);
        char line[64];
        if (fgets(line, sizeof line, stdin))
            printf("got %s", line);
        return 0;
    }
    for (int i = 0; i < 20000; i++)
        printf("line %d\n", i);
    printf("tail without newline");
    return 3;
}
