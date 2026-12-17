const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // Public pure-Zig module (no exported C symbols, safe for downstream Zig
    // packages that also link libdecaf448.a).
    const mod = b.addModule("decaf448", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Static C library artifact (`libdecaf448.a`) rooted at `src/c_api.zig`
    // with zero libc dependency, accompanied by `include/decaf448.h`.
    const c_api_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });

    const lib = b.addLibrary(.{
        .linkage = .static,
        .name = "decaf448",
        .root_module = c_api_mod,
    });
    lib.installHeader(b.path("include/decaf448.h"), "decaf448.h");
    b.installArtifact(lib);

    // Core Zig test suite (field, scalar, decaf448, keys, root).
    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    // Translate the standalone freestanding C header for C ABI parity tests.
    const translate_c = b.addTranslateC(.{
        .root_source_file = b.path("include/decaf448.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    const c_header_mod = translate_c.createModule();

    // C API unit & header-parity test suite.
    const c_api_test_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "c_header", .module = c_header_mod },
        },
    });
    const c_api_tests = b.addTest(.{
        .root_module = c_api_test_mod,
    });
    const run_c_api_tests = b.addRunArtifact(c_api_tests);

    const test_step = b.step("test", "Run Zig and C ABI unit tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_c_api_tests.step);

    // Native benchmark executable (`zig build bench -Doptimize=ReleaseFast`).
    const bench_step = b.step("bench", "Run native Decaf448 performance benchmarks");
    const bench_mod = b.createModule(.{
        .root_source_file = b.path("bench/bench.zig"),
        .target = target,
        .optimize = optimize,
    });
    bench_mod.addImport("decaf448", mod);

    const bench_exe = b.addExecutable(.{
        .name = "decaf448-bench",
        .root_module = bench_mod,
    });
    const run_bench = b.addRunArtifact(bench_exe);
    bench_step.dependOn(&run_bench.step);

    // Freestanding 32-bit embedded cross-compilation verification (ARM Cortex-M4).
    const embedded_target = b.resolveTargetQuery(.{
        .cpu_arch = .thumb,
        .os_tag = .freestanding,
        .abi = .none,
        .cpu_model = .{ .explicit = &std.Target.arm.cpu.cortex_m4 },
    });
    const embedded_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = embedded_target,
        .optimize = optimize,
        .link_libc = false,
    });
    const embedded_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "decaf448",
        .root_module = embedded_mod,
    });
    const check_embedded_step = b.step(
        "check-embedded",
        "Cross-compile libdecaf448.a for freestanding ARM Cortex-M4 (zero libc)",
    );
    check_embedded_step.dependOn(&embedded_lib.step);
}
