# Bare-metal x86-64 startup for QEMU `-kernel` (multiboot1 with explicit load addresses): entered in
# 32-bit protected mode, builds an identity map with 1 GiB pages, switches to long mode, enables SSE
# and AVX state, then calls main(). There is no IDT: any fault resets the machine, which ends the run
# (QEMU is started with -no-reboot).

    .section .multiboot, "a"
    .balign 4
mb_header:
    .long 0x1BADB002                    # magic
    .long 0x00010000                    # flags: use the address fields below
    .long -(0x1BADB002 + 0x00010000)    # checksum
    .long mb_header
    .long _load_start
    .long _load_end
    .long _bss_end
    .long _start32

    .section .text.boot, "ax"
    .code32
    .globl _start32
_start32:
    cli
    movl    $boot_stack_top, %esp

    # PML4[0] -> PDPT ; PDPT[0..3] -> four 1 GiB pages (identity map of the first 4 GiB)
    movl    $pdpt, %eax
    orl     $3, %eax
    movl    %eax, pml4
    movl    $0x00000083, pdpt
    movl    $0x40000083, pdpt + 8
    movl    $0x80000083, pdpt + 16
    movl    $0xC0000083, pdpt + 24
    movl    $pml4, %eax
    movl    %eax, %cr3

    movl    %cr4, %eax
    orl     $0x20, %eax                 # PAE
    movl    %eax, %cr4
    movl    $0xC0000080, %ecx           # EFER
    rdmsr
    orl     $0x100, %eax                # LME
    wrmsr
    movl    %cr0, %eax
    orl     $0x80000001, %eax           # PG | PE
    movl    %eax, %cr0
    lgdt    gdt_ptr
    ljmp    $0x08, $start64

    .code64
start64:
    movw    $0x10, %ax
    movw    %ax, %ds
    movw    %ax, %es
    movw    %ax, %ss
    movw    %ax, %fs
    movw    %ax, %gs

    movq    %cr0, %rax
    andq    $~4, %rax                   # clear EM
    orq     $2, %rax                    # set MP
    movq    %rax, %cr0
    movq    %cr4, %rax
    orq     $0x40600, %rax              # OSFXSR | OSXMMEXCPT | OSXSAVE
    movq    %rax, %cr4
    xorl    %ecx, %ecx
    movl    $7, %eax                    # XCR0 = x87 | SSE | AVX
    xorl    %edx, %edx
    xsetbv

    movq    $stack_top, %rsp
    call    main
    call    plat_exit
1:  hlt
    jmp     1b

    .balign 16
gdt:
    .quad   0
    .quad   0x00AF9A000000FFFF          # 64-bit code
    .quad   0x00CF92000000FFFF          # data
gdt_end:
gdt_ptr:
    .word   gdt_end - gdt - 1
    .long   gdt

    .section .bss
    .balign 4096
pml4:
    .space  4096
pdpt:
    .space  4096
    .space  4096
boot_stack_top:
