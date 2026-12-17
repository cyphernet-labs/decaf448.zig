/* QEMU `mps2-an386` (Cortex-M4): code at 0x00000000, data and stack at 0x20000000. */
MEMORY
{
    CODE (rx)  : ORIGIN = 0x00000000, LENGTH = 4M
    RAM  (rwx) : ORIGIN = 0x20000000, LENGTH = 4M
}
ENTRY(reset_handler)
SECTIONS
{
    .vectors : { KEEP(*(.vectors)) } > CODE
    .text : { *(.text*) *(.rodata*) } > CODE
    .ARM.extab : { *(.ARM.extab*) } > CODE
    .ARM.exidx : { *(.ARM.exidx*) } > CODE
    .data : { *(.data*) } > RAM
    .bss (NOLOAD) : { *(.bss*) *(COMMON) } > RAM
    /* The stack ends below the trace-marker page (CT_MARKER_CORTEX_M = 0x203F0000). */
    _stack_top = ORIGIN(RAM) + 0x300000;
}
