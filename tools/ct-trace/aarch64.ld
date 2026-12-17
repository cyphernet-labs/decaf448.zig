/* QEMU `virt` (AArch64): RAM starts at 0x40000000; load above the device tree QEMU places there. */
ENTRY(_start)
SECTIONS
{
    . = 0x40200000;
    .text : { *(.text.start) *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    . = ALIGN(4096);
    .bss : { *(.bss*) *(COMMON) }
    . = ALIGN(16);
    . = . + 0x400000;
    _stack_top = .;
}
