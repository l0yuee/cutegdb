/* A cpuid instruction next to operands that contain the opcodes of cpuid (0f a2) and rdtsc (0f 31). */
#include <stdio.h>

int main(void)
{
    unsigned cpuid_bytes, rdtsc_bytes, eax = 0x40000000, ebx, ecx = 0, edx;
    __asm__ volatile("movl $0xa20f, %0" : "=r"(cpuid_bytes));
    __asm__ volatile("movl $0x310f, %0" : "=r"(rdtsc_bytes));
    __asm__ volatile("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    printf("%x %x\n", cpuid_bytes, rdtsc_bytes);
    printf("hypervisor leaf: %x\n", eax | ebx | ecx | edx);
    return 0;
}
