/* Two calls, so a one-shot and a permanent execution breakpoint are distinguishable. */
int twice(int n)
{
    return n + 1;
}

int main(void)
{
    return twice(twice(0)) - 2;
}
