/* Bare-metal Cortex-M platform layer for QEMU `mps2-an386`: output and exit through semihosting. */
#include <stddef.h>
#include <stdint.h>

extern uint32_t _stack_top;
int main(void);
void reset_handler(void);
void fault_handler(void);

/* Initial stack pointer, reset vector, and the fault vectors (NMI .. UsageFault). */
__attribute__((section(".vectors"), used))
static const void *const vectors[16] = {
    &_stack_top, reset_handler, fault_handler, fault_handler, fault_handler, fault_handler, fault_handler,
};

static int semihost(int op, const void *arg)
{
    register int r0 __asm__("r0") = op;
    register const void *r1 __asm__("r1") = arg;
    __asm__ volatile("bkpt #0xAB" : "+r"(r0) : "r"(r1) : "memory");
    return r0;
}

void plat_puts(const char *s) { semihost(0x04, s); } /* SYS_WRITE0 */
void plat_exit(void)
{
    semihost(0x18, (const void *)0x20026); /* SYS_EXIT, ADP_Stopped_ApplicationExit */
    for (;;) {}
}

void reset_handler(void)
{
    main();
    plat_exit();
}
void fault_handler(void)
{
    plat_puts("FAULT\n");
    plat_exit();
}

/* Referenced by the unwind tables of the library object; never called. */
void __aeabi_unwind_cpp_pr0(void) {}
void __aeabi_unwind_cpp_pr1(void) {}
