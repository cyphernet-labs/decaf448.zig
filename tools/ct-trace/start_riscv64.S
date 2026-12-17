# Bare-metal RISC-V (rv64gc) startup for QEMU `virt` with `-bios none`: machine mode, no MMU.
    .section .text.start, "ax"
    .globl _start
_start:
    la      t0, trap
    csrw    mtvec, t0
    li      t0, 0x6000              # mstatus.FS: allow F/D register use
    csrs    mstatus, t0
    la      sp, _stack_top
    call    main
    call    plat_exit
1:  j       1b

# Any trap is a harness failure: report it and stop.
    .balign 4
trap:
    la      sp, _stack_top
    call    plat_fault
2:  j       2b
