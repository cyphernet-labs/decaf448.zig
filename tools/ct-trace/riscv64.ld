/* QEMU `virt` (RISC-V): RAM at 0x80000000; with `-bios none` execution starts there. */
ENTRY(_start)
SECTIONS
{
    . = 0x80000000;
    .text : { *(.text.start) *(.text*) }
    .rodata : { *(.rodata*) *(.srodata*) }
    .data : { *(.data*) *(.sdata*) }
    .bss : { *(.bss*) *(.sbss*) *(COMMON) }
    . = ALIGN(16);
    . = . + 0x400000;
    _stack_top = .;
}
