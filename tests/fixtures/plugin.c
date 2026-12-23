/* A library that a program opens with dlopen: a constructor and one function. */
int plugin_ready;

__attribute__((constructor)) void plugin_init(void)
{
    plugin_ready = 1;
}

int plugin_work(int x)
{
    return x * 2 + plugin_ready;
}
