/* Waits at a prompt that has no newline, then dies from a signal. */
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    printf("Password: ");
    fflush(stdout);
    sleep(1);
    raise(SIGKILL);
}
