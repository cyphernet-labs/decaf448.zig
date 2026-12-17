# Constant-Time Trace Check (`zig build ct-check`)

Source-level constant-time code is not enough: whether a compiler keeps a masked table scan
branch-free depends on the target, the CPU tuning, the optimize mode, and the surrounding
code. This check therefore looks at what the compiled library actually does.

Every secret-dependent function of the C API and pure-Zig type/helper layer is executed
bare-metal under QEMU, once per secret for 24 different secrets, while a tracer records

- the address of every executed instruction, and
- the address, direction and size of every memory access.

A configuration passes only if, for each operation, all 24 secrets produce the **same
instruction sequence and the same memory-access sequence**.

```sh
zig build ct-check
```

```text
constant-time trace check (672 traced calls per configuration)
  ok    zig-thumb-cortex_m4-ReleaseFast                672 calls, scalarmul = 6847024 instructions
  ok    zig-aarch64-generic-ReleaseFast                672 calls, scalarmul = 1632492 instructions
  ok    zig-x86_64-x86_64-ReleaseFast                  672 calls, scalarmul = 3476333 instructions
  ...
ct-check: 18/18 configurations constant-time
```

The step exits non-zero if any configuration fails. A first run takes one to two minutes;
emulator runs are cached afterwards and only the report is reprinted.

## Requirements

- Zig `0.17.1`.
- QEMU system emulators on `PATH`, built with TCG plugin support: `qemu-system-arm`,
  `qemu-system-aarch64`, `qemu-system-x86_64`, `qemu-system-riscv64`.
- The QEMU plugin API header `qemu-plugin.h` and the glib headers it includes. Homebrew's
  `qemu` package provides all of this. Common Homebrew and Linux include directories are
  searched automatically; add others with `-Dct-include=<dir>` (repeatable). If your
  distribution does not ship the header, use a copy of `include/qemu/qemu-plugin.h` from the
  QEMU source tree matching your emulator.

## Options

| Option | Effect |
| --- | --- |
| `-Dct-include=<dir>` | Extra include directory for `qemu-plugin.h` / `glib.h` (repeatable). |
| `-Dct-diff=<a>,<b>` | Report where traces `<a>` and `<b>` first diverge (see "Investigating a failure"). |
| `-Dgig-bin=<path>` `-Dgig-lib-dir=<path>` | Also trace the Gig library (`gig/src`): through Gig's C backend compiled by this toolchain's clang (AArch64, x86-64) and through Gig's own x86-64 backend. |

## Traced Configurations

The matrix is the `ct_matrix` table in `build.zig`; add a line there for every target, CPU
tuning and optimize mode you ship.

| Machine (QEMU) | CPU tuning | Optimize modes |
| --- | --- | --- |
| Cortex-M4 (`mps2-an386`) | `cortex_m4` | ReleaseFast, ReleaseSafe, ReleaseSmall, Debug |
| AArch64 (`virt`, `-cpu max`) | `generic` | ReleaseFast, ReleaseSafe, ReleaseSmall, Debug |
| | `apple_m1`, `neoverse_n1` | ReleaseFast |
| x86-64 (`pc`, `-cpu max`) | `x86_64` (SSE2) | ReleaseFast, ReleaseSafe, ReleaseSmall, Debug |
| | `x86_64_v3` (AVX2) | ReleaseFast |
| RISC-V (`virt`) | `baseline_rv64` (rv64gc) | ReleaseFast, ReleaseSmall, Debug |

## Traced Operations

With a secret scalar, key or tweak and fixed public inputs: `decaf448_element_scalarmul`,
`decaf448_element_scalarmul_base`, `decaf448_pubkey_from_seckey`, `decaf448_pubkey_tweak_add`,
`decaf448_seckey_tweak_add`, `decaf448_scalar_mul`, `_add`, `_sub`, `_neg`, and
`decaf448_scalar_reduce_wide`. With varying valid points (exercising decode, addition and
encode on varying field values): `decaf448_element_scalarmul` and `decaf448_element_add`.
Through `zig_shim.zig`, the check also traces the pure-Zig `KeyPair` (`fromSecretKey`,
`fromSeedWide`, `validate`, `tweakAdd`, `eql`, `ctSelect`, `ctCondSwap`), `Scalar.ctSelect`,
`Element.ctSelect`, 56-byte constant-time helpers (`ctEql56`, `ctIsZero56`, `ctSelect56`),
branchless `orderPublicKeys`, and Batcher's oblivious `sortPublicKeys` network.

The secrets are 15 pseudo-random canonical scalars plus edge shapes: `1`, `2`, `l - 1`, a
single top bit, every 4-bit window equal to `8`, every window equal to `7`, `15`, `2^223`,
and `2^445 - 1`. All of them are valid inputs, so no call takes an error path.

Two deliberately leaky functions run alongside: one loops a secret-dependent number of
times, one loads from a secret-indexed table. If the tracer does not flag both, the
configuration fails, because the check itself would be blind.

## How It Works

1. `src/c_api.zig` is compiled to an object for each configuration, exactly as a user of
   that target would build it.
2. `harness.c` plus a small platform layer (`plat_*.c`, `start_*.S`, `*.ld`) is linked with
   that object into a bare-metal image. The harness copies each secret into a fixed global
   buffer, writes a "begin" marker (`ct_marker.h`), calls the function, and writes an "end"
   marker. Buffers never move, so addresses can only differ if the library makes them differ.
3. QEMU runs the image with the plugin `cttrace.c`, which hashes the instruction addresses
   and the memory accesses between the two markers and prints one `TRACE` line per call.
4. The same harness is built natively and run once to produce reference results.
5. `analyze.zig` requires that every emulated run completed, reproduced the native results
   byte for byte, yielded one single trace per operation, and flagged both controls.

## Investigating a Failure

A failure names the operation and two trace indices:

```text
  FAIL  zig-x86_64-x86_64-ReleaseFast
          scalarmul: NOT constant-time (24 secrets: 21 distinct instruction traces, 21 distinct memory traces; e.g. traces 0 and 1)
```

Ask for the first divergence between those two traces:

```sh
zig build ct-check -Dct-diff=0,1
```

```text
          traces 0 and 1 diverge at event 3976529
            both : instruction at 119721
            both : instruction at 119723
            first: instruction at 1199df
            other: instruction at 119729
```

The last common instruction is the secret-dependent branch (or, when only the memory
traces differ, the access whose address depends on the secret). With `-Dct-diff` the
harness images are installed as `zig-out/ct-trace/<configuration>.elf`; disassemble the
reported addresses there, for example
`llvm-objdump -d --start-address=0x119700 --stop-address=0x119730 zig-out/ct-trace/zig-x86_64-x86_64-ReleaseFast.elf`.
The comparison keeps at most 16 million events of the first trace.

## What This Does and Does Not Establish

- It establishes identical control flow and identical memory-access patterns for the tested
  secrets on the tested builds, under emulation.
- It is not a timing or power measurement on hardware, and it says nothing about
  instructions whose latency depends on their operands. The library uses `u32 * u32 -> u64`
  multiplies (vector multiplies on SIMD targets); whether those are data-independent is a
  property of the CPU.
- Only configurations in the matrix are covered. Targets without a hardware multiplier
  (Cortex-M0+, RISC-V without the M extension) fall back to software multiply routines and
  are not covered.
- Validity outcomes are public by contract: functions return early on invalid inputs, and
  those paths are not traced.

## Files

| File | Purpose |
| --- | --- |
| `harness.c` | Operations, secrets, controls; prints one result line per traced call. |
| `zig_shim.zig` | Standalone C-callable wrapper for pure-Zig `KeyPair`, `Scalar`, `Element`, and 56-byte CT/sorting primitives. |
| `ct_marker.h` | Marker addresses shared by the harness and the plugin. |
| `cttrace.c` | QEMU TCG plugin: trace hashing and the `-Dct-diff` divergence report. |
| `analyze.zig` | Verdict over all runs. |
| `plat_*.c`, `start_*.S`, `*.ld` | Bare-metal startup, output and exit for each machine; `plat_host.c` for the native reference. |
