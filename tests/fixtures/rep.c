/* A repeated string instruction, for stepping over it as a whole. */
int main(void)
{
    char buf[64];
    __asm__ volatile("lea %0, %%rdi\n\tmov $64, %%ecx\n\txor %%eax, %%eax\n\trep stosb"
                     : "=m"(buf)
                     :
                     : "rdi", "rcx", "rax", "memory");
    return buf[3];
}
