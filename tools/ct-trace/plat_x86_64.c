/* Bare-metal x86-64 platform layer for QEMU `pc`: output on the debug console port, ACPI power-off. */
#include <stddef.h>
#include <stdint.h>

static inline void outb(uint16_t port, uint8_t v)
{
    __asm__ volatile("outb %0, %1" : : "a"(v), "Nd"(port));
}
static inline void outw(uint16_t port, uint16_t v)
{
    __asm__ volatile("outw %0, %1" : : "a"(v), "Nd"(port));
}

void plat_puts(const char *s)
{
    while (*s) outb(0xE9, (uint8_t)*s++); /* QEMU debug console (`-debugcon`) */
}
void plat_exit(void)
{
    outw(0x604, 0x2000); /* ACPI PM1a_CNT: SLP_EN, soft-off */
    for (;;) { __asm__ volatile("hlt"); }
}
