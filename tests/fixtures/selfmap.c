// Maps things a debugger must not misread, calls libc functions known by several names or through
// an indirect-function resolver, and loads libraries so that the debugger rereads the mappings.
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

volatile int stage;

void checkpoint(int n) { stage = n; }

#ifdef VARIANT
int variant(int x) { return x * 3 + 1; }
#endif

int main(int argc, char **argv) {
    // A second, read-only mapping of the executable, as anti-tamper code makes.
    int self_fd = open("/proc/self/exe", O_RDONLY);
    void *self = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, self_fd, 0);
    // Device mappings: reading /dev/zero never ends.
    int zero_fd = open("/dev/zero", O_RDWR);
    void *zero_private = mmap(NULL, 1 << 16, PROT_READ | PROT_WRITE, MAP_PRIVATE, zero_fd, 0);
    void *zero_shared = mmap(NULL, 1 << 16, PROT_READ | PROT_WRITE, MAP_SHARED, zero_fd, 0);
    checkpoint(1);
    void *libm = dlopen("libm.so.6", RTLD_NOW);
    checkpoint(2);
    char *copy = malloc(64);
    memcpy(copy, "abc", 4);
    printf("mapped %d %d %d %d, length %zu\n", self != MAP_FAILED, zero_private != MAP_FAILED,
           zero_shared != MAP_FAILED, libm != NULL, strlen(copy));
    fflush(stdout);
    free(copy);
    checkpoint(3);
    void *libresolv = dlopen("libresolv.so.2", RTLD_NOW);
    checkpoint(4);
    printf("loaded %d\n", libresolv != NULL);
    return 0;
}
