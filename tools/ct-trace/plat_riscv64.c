/* Bare-metal RISC-V platform layer for QEMU `virt`: 16550 UART output, SiFive test device power-off. */
#include <stddef.h>
#include <stdint.h>

void plat_puts(const char *s)
{
    volatile uint8_t *uart = (volatile uint8_t *)0x10000000;
    while (*s) *uart = (uint8_t)*s++;
}
void plat_exit(void)
{
    *(volatile uint32_t *)0x100000 = 0x5555; /* FINISHER_PASS */
    for (;;) {}
}
void plat_fault(void)
{
    plat_puts("FAULT\n");
    plat_exit();
}
