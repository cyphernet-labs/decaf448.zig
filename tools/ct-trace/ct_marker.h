/*
 * Trace markers shared by the guest harness (`harness.c`) and the QEMU plugin (`cttrace.c`).
 *
 * The harness brackets every traced call with two 32-bit stores to fixed guest addresses.
 * The plugin recognises those stores and records everything executed in between. The
 * addresses lie inside each machine's RAM but far away from the harness image and its stack,
 * so nothing else ever writes there.
 */
#ifndef CT_MARKER_H
#define CT_MARKER_H

#define CT_MARKER_CORTEX_M 0x203F0000u /* QEMU `mps2-an386`: RAM 0x20000000..0x20400000 */
#define CT_MARKER_AARCH64  0x4F000000u /* QEMU `virt`, 256 MiB RAM at 0x40000000 */
#define CT_MARKER_X86_64   0x0F000000u /* QEMU `pc`, 256 MiB RAM at 0 */
#define CT_MARKER_RISCV64  0x8F000000u /* QEMU `virt`, 256 MiB RAM at 0x80000000 */

/* A store to the marker address begins a trace; a store this many bytes above it ends it. */
#define CT_MARKER_END_OFFSET 8u

#endif
