/* A PTY line spanning many reads, interrupted by a debugger stop. */
#include <stdio.h>
#include <string.h>

static void after_output(void)
{
    puts("after stop");
}

int main(void)
{
    char chunk[4096];
    for (int i = 0; i < 512; ++i) {
        memset(chunk, 'a' + i % 26, sizeof chunk);
        if (fwrite(chunk, 1, sizeof chunk, stdout) != sizeof chunk)
            return 1;
    }
    if (fflush(stdout) != 0)
        return 1;
    after_output();
    return 0;
}
