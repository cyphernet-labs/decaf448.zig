//! Native microbenchmark suite for `decaf448.zig` (`zig build bench -Doptimize=ReleaseFast`).
//!
//! Measures median and mean latency (`ns/op` / `us/op`) and throughput (`ops/s`)
//! across scalar arithmetic (`Z_l`), prime-order Decaf448 group operations
//! (in-memory `Element` and wire-to-wire 56-byte encodings), and key tweaking.
//! Each benchmark feeds the output of iteration `i` into iteration `i + 1` or
//! passes results through `std.mem.doNotOptimizeAway` so LLVM cannot hoist or
//! dead-code-eliminate timed work.

const std = @import("std");
const builtin = @import("builtin");
const decaf448 = @import("decaf448");
const Scalar = decaf448.Scalar;
const Element = decaf448.Element;

const TRIALS: usize = 7;

fn makeScalarBytes(seed: u8, msb: u8) [56]u8 {
    var out: [56]u8 = undefined;
    for (0..55) |i| {
        out[i] = @truncate(i *% 37 +% seed);
    }
    out[55] = msb;
    return out;
}

fn makeWideBytes(seed: u8) [112]u8 {
    var out: [112]u8 = undefined;
    for (0..112) |i| {
        out[i] = @truncate(i *% 71 +% seed);
    }
    return out;
}

const Stats = struct {
    median_ns: f64,
    mean_ns: f64,
};

fn recordStats(samples_ns: *[TRIALS]u64, iters: usize) Stats {
    std.mem.sort(u64, samples_ns, {}, comptime std.sort.asc(u64));
    var total: u128 = 0;
    for (samples_ns.*) |s| total += s;
    const denom = @as(f64, @floatFromInt(iters));
    return .{
        .median_ns = @as(f64, @floatFromInt(samples_ns[TRIALS / 2])) / denom,
        .mean_ns = (@as(f64, @floatFromInt(total)) / @as(f64, @floatFromInt(TRIALS))) / denom,
    };
}

fn printRow(io: std.Io, stdout: *std.Io.Writer, name: []const u8, iters: usize, stats: Stats) !void {
    _ = io;
    const ops_per_sec = 1_000_000_000.0 / stats.median_ns;
    if (stats.median_ns >= 1000.0) {
        try stdout.print(
            "| {s:<34} | {d:>8} | {d:>9.2} us | {d:>9.2} us | {d:>11.0} ops/s |\n",
            .{ name, iters, stats.median_ns / 1000.0, stats.mean_ns / 1000.0, ops_per_sec },
        );
    } else {
        try stdout.print(
            "| {s:<34} | {d:>8} | {d:>9.1} ns | {d:>9.1} ns | {d:>11.0} ops/s |\n",
            .{ name, iters, stats.median_ns, stats.mean_ns, ops_per_sec },
        );
    }
}

fn elapsedNs(io: std.Io, start: std.Io.Timestamp) u64 {
    const dur = start.untilNow(io, .awake);
    return @intCast(@max(0, dur.nanoseconds));
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var stdout_buf: [4096]u8 = undefined;
    var stdout_file = std.Io.File.stdout().writer(io, &stdout_buf);
    const stdout = &stdout_file.interface;

    try stdout.print(
        \\decaf448.zig Native Benchmark Suite ({s}-{s}, optimize={s}, {d} trials)
        \\+------------------------------------+----------+--------------+--------------+-------------------+
        \\| Operation                          |   Iters  |    Median    |     Mean     |     Throughput    |
        \\+------------------------------------+----------+--------------+--------------+-------------------+
        \\
    , .{
        @tagName(builtin.cpu.arch),
        @tagName(builtin.os.tag),
        @tagName(builtin.mode),
        TRIALS,
    });
    if (builtin.mode == .debug) {
        try stdout.print("| NOTE: Debug build active; run `zig build bench -Doptimize=ReleaseFast` for release timings.     |\n", .{});
        try stdout.print("+------------------------------------+----------+--------------+--------------+-------------------+\n", .{});
    }

    const scale: usize = if (builtin.mode == .debug) 20 else 1;

    const sk_a_bytes = makeScalarBytes(13, 0x2a);
    const sk_b_bytes = makeScalarBytes(91, 0x31);
    const wide_bytes = makeWideBytes(19);
    const s_a = try Scalar.fromBytesCanonical(sk_a_bytes);
    const s_b = try Scalar.fromBytesCanonical(sk_b_bytes);
    const pk_a_bytes = try decaf448.derivePublicKey(sk_a_bytes);
    const elem_a = try Element.decode(pk_a_bytes);
    const elem_b = Element.scalarMulBase(s_b);

    var samples: [TRIALS]u64 = undefined;

    // 1. Scalar.add
    {
        const iters = 200_000 / scale;
        var acc = s_a;
        for (0..1_000) |_| acc = acc.add(s_b);
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                acc = acc.add(s_b);
            }
            slot.* = elapsedNs(io, t0);
            std.mem.doNotOptimizeAway(&acc);
        }
        try printRow(io, stdout, "Scalar.add", iters, recordStats(&samples, iters));
    }

    // 2. Scalar.mul
    {
        const iters = 100_000 / scale;
        var acc = s_a;
        for (0..1_000) |_| acc = acc.mul(s_b);
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                acc = acc.mul(s_b);
            }
            slot.* = elapsedNs(io, t0);
            std.mem.doNotOptimizeAway(&acc);
        }
        try printRow(io, stdout, "Scalar.mul", iters, recordStats(&samples, iters));
    }

    // 3. Scalar.fromBytesWide (112B -> Z_l)
    {
        const iters = 100_000 / scale;
        var w = wide_bytes;
        for (0..1_000) |_| {
            const r = Scalar.fromBytesWide(w);
            w[0] ^= @truncate(r.limbs[0]);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&w);
                const r = Scalar.fromBytesWide(w);
                std.mem.doNotOptimizeAway(&r);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(io, stdout, "Scalar.fromBytesWide (112B)", iters, recordStats(&samples, iters));
    }

    // 4. Element.add (in-memory extended Edwards448)
    {
        const iters = 100_000 / scale;
        var acc = elem_a;
        for (0..500) |_| acc = acc.add(elem_b);
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                acc = acc.add(elem_b);
            }
            slot.* = elapsedNs(io, t0);
            std.mem.doNotOptimizeAway(&acc);
        }
        try printRow(io, stdout, "Element.add (in-memory)", iters, recordStats(&samples, iters));
    }

    // 5. Element.dbl (in-memory extended Edwards448)
    {
        const iters = 100_000 / scale;
        var acc = elem_a;
        for (0..500) |_| acc = acc.dbl();
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                acc = acc.dbl();
            }
            slot.* = elapsedNs(io, t0);
            std.mem.doNotOptimizeAway(&acc);
        }
        try printRow(io, stdout, "Element.dbl (in-memory)", iters, recordStats(&samples, iters));
    }

    // 6. Element.decode (56B -> Element)
    {
        const iters = 2_000 / scale;
        var enc = pk_a_bytes;
        for (0..100) |_| {
            const p = try Element.decode(enc);
            std.mem.doNotOptimizeAway(&p);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&enc);
                const p = Element.decode(enc) catch unreachable;
                std.mem.doNotOptimizeAway(&p);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(io, stdout, "Element.decode (56B)", iters, recordStats(&samples, iters));
    }

    // 7. Element.encode (Element -> 56B)
    {
        const iters = 2_000 / scale;
        var p = elem_a;
        for (0..100) |_| {
            const enc = p.encode();
            std.mem.doNotOptimizeAway(&enc);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&p);
                const enc = p.encode();
                std.mem.doNotOptimizeAway(&enc);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(io, stdout, "Element.encode (56B)", iters, recordStats(&samples, iters));
    }

    // 8. Element.scalarMulBase (in-memory, excluding final encode)
    {
        const iters = @max(10, 1_000 / scale);
        var sc = s_a;
        for (0..50) |_| {
            const p = Element.scalarMulBase(sc);
            std.mem.doNotOptimizeAway(&p);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sc);
                const p = Element.scalarMulBase(sc);
                std.mem.doNotOptimizeAway(&p);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(io, stdout, "Element.scalarMulBase (point)", iters, recordStats(&samples, iters));
    }

    // 9. Element.scalarMul (in-memory variable-base, excluding decode/encode)
    {
        const iters = @max(10, 500 / scale);
        var base = elem_a;
        var sc = s_b;
        for (0..25) |_| {
            const p = base.scalarMul(sc);
            std.mem.doNotOptimizeAway(&p);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&base);
                std.mem.doNotOptimizeAway(&sc);
                const p = base.scalarMul(sc);
                std.mem.doNotOptimizeAway(&p);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(io, stdout, "Element.scalarMul (point)", iters, recordStats(&samples, iters));
    }

    // 10. derivePublicKey (56B sk -> 56B pk, full validate + scalarMulBase + encode)
    {
        const iters = @max(10, 1_000 / scale);
        var sk = sk_a_bytes;
        for (0..50) |_| {
            const pk = try decaf448.derivePublicKey(sk);
            std.mem.doNotOptimizeAway(&pk);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sk);
                const pk = decaf448.derivePublicKey(sk) catch unreachable;
                std.mem.doNotOptimizeAway(&pk);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(io, stdout, "derivePublicKey (56B -> 56B)", iters, recordStats(&samples, iters));
    }

    // 11. tweakAddPublic (56B pk + 56B tweak -> 56B pk)
    {
        const iters = @max(10, 1_000 / scale);
        var pk = pk_a_bytes;
        var tw = sk_b_bytes;
        for (0..50) |_| {
            const out = try decaf448.tweakAddPublic(pk, tw);
            std.mem.doNotOptimizeAway(&out);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&pk);
                std.mem.doNotOptimizeAway(&tw);
                const out = decaf448.tweakAddPublic(pk, tw) catch unreachable;
                std.mem.doNotOptimizeAway(&out);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(io, stdout, "tweakAddPublic (56B -> 56B)", iters, recordStats(&samples, iters));
    }

    // 12. ECDH shared point (56B decode + scalarMul + 56B encode)
    {
        const iters = @max(10, 500 / scale);
        var pk = pk_a_bytes;
        var sk = sk_b_bytes;
        for (0..25) |_| {
            const ep = Element.decode(pk) catch unreachable;
            var sc = Scalar.fromBytesCanonical(sk) catch unreachable;
            defer sc.zeroize();
            const shared = ep.scalarMul(sc).encode();
            std.mem.doNotOptimizeAway(&shared);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&pk);
                std.mem.doNotOptimizeAway(&sk);
                const ep = Element.decode(pk) catch unreachable;
                var sc = Scalar.fromBytesCanonical(sk) catch unreachable;
                defer sc.zeroize();
                const shared = ep.scalarMul(sc).encode();
                std.mem.doNotOptimizeAway(&shared);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(io, stdout, "scalarmul wire-to-wire (56B)", iters, recordStats(&samples, iters));
    }

    try stdout.print("+------------------------------------+----------+--------------+--------------+-------------------+\n", .{});
    try stdout.flush();
}
