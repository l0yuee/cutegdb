#include <signal.h>
#include <stdio.h>

static int line = 0;

static void handler(int number)
{
    printf("handled %d\n", number);
    fflush(stdout);
}

static int add(int a, int b)
{
    return a + b;
}

int main(void)
{
    signal(SIGUSR1, handler);
    raise(SIGUSR1);
    line = add(2, 3);
    printf("after %d\n", line);
    return 0;
}
