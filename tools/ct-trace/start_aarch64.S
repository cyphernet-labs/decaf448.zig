// Bare-metal AArch64 startup for QEMU `virt` (entered at EL1): stack, exception vectors,
// FP/SIMD/SVE enable, identity-mapped MMU, then main().
    .section .text.start, "ax"
    .globl _start
_start:
    ldr     x0, =_stack_top
    mov     sp, x0
    ldr     x0, =vectors
    msr     vbar_el1, x0

    // CPACR_EL1: FPEN (bits 21:20) and ZEN (bits 17:16) so NEON and SVE code does not trap.
    mov     x0, #0x330000
    msr     cpacr_el1, x0
    isb

    // Identity map the first 4 GiB with 1 GiB blocks of Normal memory. With the MMU off, RAM
    // is treated as Device memory and the unaligned vector loads of ordinary code would fault.
    ldr     x0, =l1_table
    mov     x1, #0
1:  lsl     x2, x1, #30
    mov     x3, #0x701              // valid block | AttrIdx 0 | AP RW (EL1) | inner shareable | AF
    orr     x2, x2, x3
    str     x2, [x0, x1, lsl #3]
    add     x1, x1, #1
    cmp     x1, #4
    b.ne    1b
    msr     ttbr0_el1, x0
    mov     x0, #0xff               // MAIR attribute 0: Normal memory, write-back cacheable
    msr     mair_el1, x0
    ldr     x0, =0x200803519        // T0SZ = 25 (39-bit VA), 4 KiB granule, TTBR1 walks off, 40-bit PA
    msr     tcr_el1, x0
    isb
    mrs     x0, sctlr_el1
    orr     x0, x0, #(1 << 0)       // M: MMU on
    orr     x0, x0, #(1 << 2)       // C: data cache
    orr     x0, x0, #(1 << 12)      // I: instruction cache
    msr     sctlr_el1, x0
    isb

    bl      main
    bl      plat_exit
2:  b       2b

// Any exception is a harness failure: report it and stop.
    .balign 2048
vectors:
    .rept 16
    .balign 128
    b       plat_fault
    .endr

    .section .bss
    .balign 4096
l1_table:
    .space 4096
