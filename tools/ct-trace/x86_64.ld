/* Flat image loaded by QEMU's multiboot loader at 1 MiB. */
ENTRY(_start32)
SECTIONS
{
    . = 0x100000;
    _load_start = .;
    .multiboot : { KEEP(*(.multiboot)) }
    .text : { *(.text.boot) *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    _load_end = .;
    .bss : { *(.bss*) *(COMMON) }
    . = ALIGN(16);
    . = . + 0x400000;
    stack_top = .;
    _bss_end = .;
    /DISCARD/ : { *(.eh_frame*) *(.comment) *(.note*) }
}
