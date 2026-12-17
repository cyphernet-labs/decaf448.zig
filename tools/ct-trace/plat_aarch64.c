/* Bare-metal AArch64 platform layer for QEMU `virt`: output and exit through semihosting. */
#include <stddef.h>
#include <stdint.h>

static long semihost(long op, const void *arg)
{
    register long x0 __asm__("x0") = op;
    register const void *x1 __asm__("x1") = arg;
    __asm__ volatile("hlt #0xf000" : "+r"(x0) : "r"(x1) : "memory");
    return x0;
}

void plat_puts(const char *s) { semihost(0x04, s); } /* SYS_WRITE0 */
void plat_exit(void)
{
    static const uint64_t block[2] = { 0x20026, 0 }; /* ADP_Stopped_ApplicationExit, status 0 */
    semihost(0x18, block);                           /* SYS_EXIT */
    for (;;) {}
}
void plat_fault(void)
{
    plat_puts("FAULT\n");
    plat_exit();
}
