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

    // Constant-time trace check under QEMU (`zig build ct-check`).
    addCtCheckStep(b);
}

// ============================================================================
// Constant-Time Trace Check (`zig build ct-check`)
// ============================================================================
//
// Executes every secret-dependent C API function bare-metal under QEMU with many
// different secrets and requires identical instruction-address and memory-address
// traces (see `tools/ct-trace/README.md`). Nothing below is built unless the
// `ct-check` step is requested; it needs the `qemu-system-*` emulators on `PATH`
// and the QEMU plugin header (`qemu-plugin.h`, which includes `glib.h`).

const ct_dir = "tools/ct-trace";

/// Directories searched for `qemu-plugin.h` and the glib headers it includes
/// (Homebrew on Apple Silicon and Intel, common Linux layouts). Directories that
/// do not exist are ignored by the C compiler; add others with `-Dct-include=<dir>`.
const ct_plugin_include_dirs = [_][]const u8{
    "/opt/homebrew/include",
    "/opt/homebrew/include/glib-2.0",
    "/opt/homebrew/lib/glib-2.0/include",
    "/usr/local/include",
    "/usr/local/include/glib-2.0",
    "/usr/local/lib/glib-2.0/include",
    "/usr/include/glib-2.0",
    "/usr/lib/x86_64-linux-gnu/glib-2.0/include",
    "/usr/lib/aarch64-linux-gnu/glib-2.0/include",
    "/usr/lib64/glib-2.0/include",
    "/usr/lib/glib-2.0/include",
};

/// One emulated machine: how the bare-metal harness is built for it and run on it.
const CtPlatform = struct {
    /// Target triple without the CPU model.
    triple: []const u8,
    /// Platform C file, startup assembly and linker script inside `tools/ct-trace`.
    plat_c: []const u8,
    start_asm: ?[]const u8 = null,
    linker_script: []const u8,
    entry: []const u8,
    /// QEMU's multiboot loader (x86-64) takes a flat binary instead of an ELF image.
    flat_image: bool = false,
    code_model: std.builtin.CodeModel = .default,
    qemu: []const u8,
    qemu_args: []const []const u8,
};

const ct_cortex_m: CtPlatform = .{
    .triple = "thumb-freestanding-eabi",
    .plat_c = "plat_cortex_m.c",
    .linker_script = "cortex_m.ld",
    .entry = "reset_handler",
    .qemu = "qemu-system-arm",
    .qemu_args = &.{
        "-M",                  "mps2-an386",
        "-cpu",                "cortex-m4",
        "-serial",             "none",
        "-semihosting-config", "enable=on,target=native",
    },
};

const ct_aarch64: CtPlatform = .{
    .triple = "aarch64-freestanding",
    .plat_c = "plat_aarch64.c",
    .start_asm = "start_aarch64.S",
    .linker_script = "aarch64.ld",
    .entry = "_start",
    .qemu = "qemu-system-aarch64",
    .qemu_args = &.{
        "-M",                  "virt",
        "-cpu",                "max",
        "-m",                  "256M",
        "-serial",             "none",
        "-semihosting-config", "enable=on,target=native",
    },
};

const ct_x86_64: CtPlatform = .{
    .triple = "x86_64-freestanding",
    .plat_c = "plat_x86_64.c",
    .start_asm = "start_x86_64.S",
    .linker_script = "x86_64.ld",
    .entry = "_start32",
    .flat_image = true,
    .qemu = "qemu-system-x86_64",
    .qemu_args = &.{
        "-cpu",       "max",
        "-m",         "256M",
        "-serial",    "none",
        "-no-reboot", "-debugcon",
        "stdio",
    },
};

const ct_riscv64: CtPlatform = .{
    .triple = "riscv64-freestanding",
    .plat_c = "plat_riscv64.c",
    .start_asm = "start_riscv64.S",
    .linker_script = "riscv64.ld",
    .entry = "_start",
    .code_model = .medium,
    .qemu = "qemu-system-riscv64",
    .qemu_args = &.{
        "-M",      "virt",
        "-m",      "256M",
        "-bios",   "none",
        "-serial", "stdio",
    },
};

/// One library build to trace: platform, CPU tuning and optimize mode.
const CtConfig = struct {
    platform: *const CtPlatform,
    cpu: []const u8,
    optimize: std.builtin.OptimizeMode,
};

/// Configurations traced by `zig build ct-check`. Whether a compiler keeps a masked
/// table scan branch-free depends on the target, the CPU tuning and the optimize
/// mode, so every shipped configuration belongs in this list.
const ct_matrix = [_]CtConfig{
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .ReleaseFast },
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .ReleaseSafe },
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .ReleaseSmall },
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .Debug },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .ReleaseFast },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .ReleaseSafe },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .ReleaseSmall },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .Debug },
    .{ .platform = &ct_aarch64, .cpu = "apple_m1", .optimize = .ReleaseFast },
    .{ .platform = &ct_aarch64, .cpu = "neoverse_n1", .optimize = .ReleaseFast },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .ReleaseFast },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .ReleaseSafe },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .ReleaseSmall },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .Debug },
    .{ .platform = &ct_x86_64, .cpu = "x86_64_v3", .optimize = .ReleaseFast },
    .{ .platform = &ct_riscv64, .cpu = "baseline_rv64", .optimize = .ReleaseFast },
    .{ .platform = &ct_riscv64, .cpu = "baseline_rv64", .optimize = .ReleaseSmall },
    .{ .platform = &ct_riscv64, .cpu = "baseline_rv64", .optimize = .Debug },
};

/// The library under test, in one of the forms the harness can link.
const CtLibrary = union(enum) {
    /// `src/c_api.zig` + `tools/ct-trace/zig_shim.zig` compiled by this build.
    zig_objects: struct {
        c_api: *std.Build.Step.Compile,
        zig_shim: *std.Build.Step.Compile,
    },
    /// Object file emitted by Gig's own backend.
    object_file: std.Build.LazyPath,
    /// C source emitted by Gig's C backend, plus the directory holding `gig.h`.
    gig_c: struct { source: std.Build.LazyPath, include_dir: []const u8 },
};

fn ctModeName(optimize: std.builtin.OptimizeMode) []const u8 {
    return switch (optimize) {
        .Debug => "Debug",
        .ReleaseSafe => "ReleaseSafe",
        .ReleaseFast => "ReleaseFast",
        .ReleaseSmall => "ReleaseSmall",
    };
}

fn ctTarget(b: *std.Build, triple: []const u8, cpu: []const u8) std.Build.ResolvedTarget {
    const query = std.Target.Query.parse(.{ .arch_os_abi = triple, .cpu_features = cpu }) catch
        @panic("invalid ct-check target");
    return b.resolveTargetQuery(query);
}

fn ctZigLibrary(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    code_model: std.builtin.CodeModel,
) *std.Build.Step.Compile {
    return b.addObject(.{
        .name = "decaf448",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/c_api.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
            .code_model = code_model,
        }),
    });
}

fn ctZigShim(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    code_model: std.builtin.CodeModel,
) *std.Build.Step.Compile {
    const decaf_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .code_model = code_model,
    });
    return b.addObject(.{
        .name = "decaf448-zig-shim",
        .root_module = b.createModule(.{
            .root_source_file = b.path(ct_dir ++ "/zig_shim.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
            .code_model = code_model,
            .imports = &.{
                .{ .name = "decaf448", .module = decaf_mod },
            },
        }),
    });
}
/// State shared by all runs of the `ct-check` step.
const CtContext = struct {
    step: *std.Build.Step,
    report: *std.Build.Step.Run,
    plugin: *std.Build.Step.Compile,
    /// `-Dct-diff=<a>,<b>`: ask the tracer where traces `a` and `b` first diverge.
    diff: ?[]const u8,
};

/// Links the harness with `library` for `platform`, runs it under QEMU with the
/// tracer plugin, and hands the captured output to the report step. `name` labels
/// the configuration in the report.
fn addCtRun(
    b: *std.Build,
    ctx: CtContext,
    platform: *const CtPlatform,
    target: std.Build.ResolvedTarget,
    name: []const u8,
    library: CtLibrary,
) void {
    const mod = b.createModule(.{
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = false,
        .code_model = platform.code_model,
    });
    const harness_flags: []const []const u8 = switch (library) {
        .zig_objects => &.{ "-ffreestanding", "-DCT_TRACE_ZIG_TYPES" },
        else => &.{"-ffreestanding"},
    };
    mod.addCSourceFiles(.{
        .root = b.path(ct_dir),
        .files = &.{ "harness.c", platform.plat_c },
        .flags = harness_flags,
    });
    if (platform.start_asm) |start_asm| {
        mod.addAssemblyFile(b.path(b.fmt("{s}/{s}", .{ ct_dir, start_asm })));
    }
    mod.addIncludePath(b.path("include"));
    switch (library) {
        .zig_objects => |objs| {
            mod.addObject(objs.c_api);
            mod.addObject(objs.zig_shim);
        },
        .object_file => |file| mod.addObjectFile(file),
        .gig_c => |gig_c| {
            mod.addCSourceFile(.{
                .file = gig_c.source,
                .flags = &.{ "-ffreestanding", "-std=c11", "-O3", "-fno-strict-aliasing", "-w" },
            });
            mod.addIncludePath(.{ .cwd_relative = gig_c.include_dir });
        },
    }

    const harness = b.addExecutable(.{ .name = "ct-harness", .root_module = mod });
    harness.setLinkerScript(b.path(b.fmt("{s}/{s}", .{ ct_dir, platform.linker_script })));
    harness.entry = .{ .symbol_name = platform.entry };
    const image = if (platform.flat_image)
        harness.addObjCopy(.{ .format = .binary }).getOutput()
    else
        harness.getEmittedBin();

    const qemu = b.addSystemCommand(&.{ platform.qemu, "-display", "none", "-monitor", "none" });
    qemu.addArgs(platform.qemu_args);
    qemu.addArg("-kernel");
    qemu.addFileArg(image);
    qemu.addArg("-plugin");
    qemu.addFileArg(ctx.plugin.getEmittedBin());
    if (ctx.diff) |indices| {
        // The reported addresses refer to the harness image; keep it where it can be disassembled.
        qemu.setEnvironmentVariable("CTTRACE_DIFF", indices);
        const install = b.addInstallFile(harness.getEmittedBin(), b.fmt("ct-trace/{s}.elf", .{name}));
        ctx.step.dependOn(&install.step);
    }

    ctx.report.addArg(name);
    ctx.report.addFileArg(qemu.captureStdOut(.{}));
    ctx.report.addFileArg(qemu.captureStdErr(.{}));
}

fn addCtCheckStep(b: *std.Build) void {
    const step = b.step(
        "ct-check",
        "Trace-check constant-time execution under QEMU (see tools/ct-trace/README.md)",
    );
    const extra_include_dirs = b.option(
        []const []const u8,
        "ct-include",
        "ct-check: extra include directory for qemu-plugin.h / glib.h (may be repeated)",
    ) orelse &.{};
    const diff = b.option(
        []const u8,
        "ct-diff",
        "ct-check: report where two traces first diverge, e.g. -Dct-diff=0,1",
    );
    const gig_bin = b.option(
        []const u8,
        "gig-bin",
        "ct-check: path to the `gig` compiler; also traces the Gig library",
    );
    const gig_lib_dir = b.option(
        []const u8,
        "gig-lib-dir",
        "ct-check: path to the Gig `lib/` directory (required with -Dgig-bin)",
    );
    const host = b.graph.host;

    // Tracer plugin loaded by QEMU; its `qemu_plugin_*` imports are resolved by the emulator.
    const plugin_mod = b.createModule(.{ .target = host, .optimize = .ReleaseFast, .link_libc = true });
    plugin_mod.addCSourceFile(.{ .file = b.path(ct_dir ++ "/cttrace.c"), .flags = &.{} });
    for (extra_include_dirs) |dir| plugin_mod.addIncludePath(.{ .cwd_relative = dir });
    for (ct_plugin_include_dirs) |dir| plugin_mod.addSystemIncludePath(.{ .cwd_relative = dir });
    const plugin = b.addLibrary(.{ .linkage = .dynamic, .name = "cttrace", .root_module = plugin_mod });
    plugin.linker_allow_shlib_undefined = true;

    // Verdict over all runs; always re-executed so the report is printed on every invocation.
    const analyze = b.addExecutable(.{
        .name = "ct-analyze",
        .root_module = b.createModule(.{
            .root_source_file = b.path(ct_dir ++ "/analyze.zig"),
            .target = host,
            .optimize = .ReleaseSafe,
        }),
    });
    const report = b.addRunArtifact(analyze);
    report.has_side_effects = true;
    step.dependOn(&report.step);
    const ctx: CtContext = .{ .step = step, .report = report, .plugin = plugin, .diff = diff };

    // Reference results: the same harness built and run natively against the native library.
    const reference_mod = b.createModule(.{ .target = host, .optimize = .ReleaseFast, .link_libc = true });
    reference_mod.addCSourceFiles(.{
        .root = b.path(ct_dir),
        .files = &.{ "harness.c", "plat_host.c" },
        .flags = &.{ "-DCT_HOST", "-DCT_TRACE_ZIG_TYPES" },
    });
    reference_mod.addIncludePath(b.path("include"));
    reference_mod.addObject(ctZigLibrary(b, host, .ReleaseFast, .default));
    reference_mod.addObject(ctZigShim(b, host, .ReleaseFast, .default));
    const reference = b.addRunArtifact(b.addExecutable(.{ .name = "ct-reference", .root_module = reference_mod }));
    report.addFileArg(reference.captureStdOut(.{}));

    for (ct_matrix) |config| {
        const target = ctTarget(b, config.platform.triple, config.cpu);
        const name = b.fmt("zig-{s}-{s}-{s}", .{
            @tagName(target.result.cpu.arch), config.cpu, ctModeName(config.optimize),
        });
        const library = ctZigLibrary(b, target, config.optimize, config.platform.code_model);
        const shim = ctZigShim(b, target, config.optimize, config.platform.code_model);
        addCtRun(b, ctx, config.platform, target, name, .{
            .zig_objects = .{ .c_api = library, .zig_shim = shim },
        });
    }

    // Optional: the Gig library, through Gig's C backend (compiled by this toolchain's clang)
    // and through Gig's own x86-64 backend.
    if (gig_bin) |gig| {
        const gig_report = b.addRunArtifact(analyze);
        gig_report.has_side_effects = true;
        step.dependOn(&gig_report.step);
        const gig_ref_mod = b.createModule(.{ .target = host, .optimize = .ReleaseFast, .link_libc = true });
        gig_ref_mod.addCSourceFiles(.{
            .root = b.path(ct_dir),
            .files = &.{ "harness.c", "plat_host.c" },
            .flags = &.{"-DCT_HOST"},
        });
        gig_ref_mod.addIncludePath(b.path("include"));
        gig_ref_mod.addObject(ctZigLibrary(b, host, .ReleaseFast, .default));
        const gig_ref = b.addRunArtifact(b.addExecutable(.{ .name = "ct-gig-reference", .root_module = gig_ref_mod }));
        gig_report.addFileArg(gig_ref.captureStdOut(.{}));
        const gig_ctx: CtContext = .{ .step = step, .report = gig_report, .plugin = plugin, .diff = diff };

        const lib_dir = gig_lib_dir orelse @panic("-Dgig-bin requires -Dgig-lib-dir");
        const gig_sources = [_][]const u8{ "concurrent", "decaf448", "field", "keys", "root", "scalar" };

        for ([_]struct { platform: *const CtPlatform, cpu: []const u8 }{
            .{ .platform = &ct_aarch64, .cpu = "generic" },
            .{ .platform = &ct_x86_64, .cpu = "x86_64" },
        }) |config| {
            const emit_c = b.addSystemCommand(&.{
                gig,       "build-lib",            "--zig-lib-dir", lib_dir,
                "-target", config.platform.triple, "-ofmt=c",       "-OReleaseFast",
            });
            emit_c.addFileArg(b.path("gig/src/c_api.gig"));
            for (gig_sources) |name| emit_c.addFileInput(b.path(b.fmt("gig/src/{s}.gig", .{name})));
            const source = emit_c.addPrefixedOutputFileArg("-femit-bin=", "decaf448_gig.c");

            const target = ctTarget(b, config.platform.triple, config.cpu);
            const name = b.fmt("gig-{s}-c-backend", .{@tagName(target.result.cpu.arch)});
            addCtRun(b, gig_ctx, config.platform, target, name, .{
                .gig_c = .{ .source = source, .include_dir = lib_dir },
            });
        }

        const emit_obj = b.addSystemCommand(&.{
            gig,       "build-obj",      "--zig-lib-dir", lib_dir,
            "-target", ct_x86_64.triple, "-OReleaseFast",
        });
        emit_obj.addFileArg(b.path("gig/src/c_api.gig"));
        for (gig_sources) |name| emit_obj.addFileInput(b.path(b.fmt("gig/src/{s}.gig", .{name})));
        const object = emit_obj.addPrefixedOutputFileArg("-femit-bin=", "decaf448_gig.o");
        const native_target = ctTarget(b, ct_x86_64.triple, "x86_64");
        addCtRun(b, gig_ctx, &ct_x86_64, native_target, "gig-x86_64-native-backend", .{
            .object_file = object,
        });
    }
}
