/* Opens the library named by its argument after it has started, then calls into it. */
#include <dlfcn.h>
#include <stdio.h>

void after_open(void *handle)
{
    (void)handle;
}

int main(int argc, char **argv)
{
    if (argc < 2)
        return 2;
    void *handle = dlopen(argv[1], RTLD_NOW);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        return 1;
    }
    after_open(handle);
    int (*work)(int) = (int (*)(int))dlsym(handle, "plugin_work");
    printf("work=%d\n", work(20));
    return 0;
}
