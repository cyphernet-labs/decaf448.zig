//! Verdict for the constant-time trace check (`zig build ct-check`).
//!
//! Usage: ct-analyze <reference> { <label> <captured stdout> <captured stderr> }...
//!
//! `<reference>` is the output of the harness built natively. Each further triple is one
//! emulated run: its label and the two captured output streams of QEMU, which together
//! contain the harness lines (`T <operation> <secret> <rc> <hex>`, then `DONE`) and the
//! tracer lines (`TRACE <index> <instructions> <accesses> <insn hash> <memory hash>`, plus
//! `DIFF ...` lines when a divergence report was requested with `-Dct-diff=<a>,<b>`).
//!
//! A configuration passes when
//!   1. the run completed and its results equal the native reference byte for byte,
//!   2. for every operation all secrets produced one single instruction trace and one single
//!      memory-access trace, and
//!   3. both deliberately leaky controls were flagged (otherwise the tracer saw nothing).

const std = @import("std");

const Trace = struct {
    n_insn: u64,
    n_mem: u64,
    h_pc: u64,
    h_mem: u64,
};

const Run = struct {
    guest: std.ArrayList([]const u8) = .empty,
    traces: std.ArrayList(Trace) = .empty,
    diff: std.ArrayList([]const u8) = .empty,
    done: bool = false,
    faulted: bool = false,
};

/// Splits captured output into harness lines and tracer lines.
fn collect(gpa: std.mem.Allocator, run: *Run, data: []const u8) !void {
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.startsWith(u8, line, "T ")) {
            try run.guest.append(gpa, line);
        } else if (std.mem.startsWith(u8, line, "TRACE ")) {
            var fields = std.mem.tokenizeScalar(u8, line[6..], ' ');
            _ = fields.next() orelse return error.MalformedTraceLine; // index
            const n_insn = fields.next() orelse return error.MalformedTraceLine;
            const n_mem = fields.next() orelse return error.MalformedTraceLine;
            const h_pc = fields.next() orelse return error.MalformedTraceLine;
            const h_mem = fields.next() orelse return error.MalformedTraceLine;
            try run.traces.append(gpa, .{
                .n_insn = try std.fmt.parseInt(u64, n_insn, 10),
                .n_mem = try std.fmt.parseInt(u64, n_mem, 10),
                .h_pc = try std.fmt.parseInt(u64, h_pc, 16),
                .h_mem = try std.fmt.parseInt(u64, h_mem, 16),
            });
        } else if (std.mem.startsWith(u8, line, "DIFF ")) {
            try run.diff.append(gpa, line[5..]);
        } else if (std.mem.eql(u8, line, "DONE")) {
            run.done = true;
        } else if (std.mem.eql(u8, line, "FAULT")) {
            run.faulted = true;
        }
    }
}

/// Operation name of a harness line `T <operation> <secret> <rc> <hex>`.
fn operation(line: []const u8) []const u8 {
    var fields = std.mem.tokenizeScalar(u8, line, ' ');
    _ = fields.next();
    return fields.next() orelse "";
}

const Distinct = struct {
    count: usize,
    /// Index of the first trace that differs from the first trace of the group.
    first_other: usize,
};

/// Counts distinct traces in `group`, comparing control flow (`by_memory == false`) or
/// memory access pattern (`by_memory == true`).
fn countDistinct(group: []const Trace, by_memory: bool) Distinct {
    var count: usize = 0;
    var first_other: usize = 0;
    for (group, 0..) |t, i| {
        var seen = false;
        for (group[0..i]) |prev| {
            const same = if (by_memory)
                prev.n_mem == t.n_mem and prev.h_mem == t.h_mem
            else
                prev.n_insn == t.n_insn and prev.h_pc == t.h_pc;
            if (same) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            count += 1;
            if (count == 2) first_other = i;
        }
    }
    return .{ .count = count, .first_other = first_other };
}

/// Prints the verdict for one configuration and returns whether it passed.
fn judge(out: *std.Io.Writer, label: []const u8, reference: []const []const u8, run: *const Run) !bool {
    const guest = run.guest.items;
    const traces = run.traces.items;

    if (run.faulted or !run.done or guest.len != reference.len or traces.len != guest.len) {
        try out.print("  FAIL  {s}\n", .{label});
        try out.print("          incomplete run: {d} of {d} calls, {d} traces{s}\n", .{
            guest.len,                                  reference.len, traces.len,
            if (run.faulted) ", guest faulted" else "",
        });
        return false;
    }
    for (guest, reference, 0..) |got, want, i| {
        if (!std.mem.eql(u8, got, want)) {
            try out.print("  FAIL  {s}\n", .{label});
            try out.print("          call {d} differs from the native reference:\n", .{i});
            try out.print("            emulated: {s}\n            native:   {s}\n", .{ got, want });
            return false;
        }
    }

    var ok = true;
    var info_insns: u64 = traces[0].n_insn;
    var start: usize = 0;
    while (start < guest.len) {
        const op = operation(guest[start]);
        var end = start + 1;
        while (end < guest.len and std.mem.eql(u8, operation(guest[end]), op)) end += 1;
        const group = traces[start..end];
        const flow = countDistinct(group, false);
        const memory = countDistinct(group, true);

        var problem: ?[]const u8 = null;
        if (std.mem.eql(u8, op, "control_leaky_branch")) {
            if (flow.count < 2) problem = "leaky-branch control was NOT detected";
        } else if (std.mem.eql(u8, op, "control_leaky_lookup")) {
            if (memory.count < 2) problem = "leaky-lookup control was NOT detected";
        } else if (flow.count != 1 or memory.count != 1) {
            problem = "NOT constant-time";
        }
        if (std.mem.eql(u8, op, "scalarmul")) info_insns = group[0].n_insn;

        if (problem) |text| {
            if (ok) try out.print("  FAIL  {s}\n", .{label});
            ok = false;
            try out.print(
                "          {s}: {s} ({d} secrets: {d} distinct instruction traces, {d} distinct memory traces",
                .{ op, text, group.len, flow.count, memory.count },
            );
            if (flow.count > 1) {
                try out.print("; e.g. traces {d} and {d}", .{ start, start + flow.first_other });
            } else if (memory.count > 1) {
                try out.print("; e.g. traces {d} and {d}", .{ start, start + memory.first_other });
            }
            try out.print(")\n", .{});
        }
        start = end;
    }
    if (ok) {
        try out.print("  ok    {s:<46} {d} calls, scalarmul = {d} instructions\n", .{ label, guest.len, info_insns });
    }
    return ok;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var stdout_buf: [4096]u8 = undefined;
    var stdout_file = std.Io.File.stdout().writer(io, &stdout_buf);
    const out = &stdout_file.interface;

    if (args.len < 2 or (args.len - 2) % 3 != 0) {
        try out.print("usage: ct-analyze <reference> {{ <label> <stdout> <stderr> }}...\n", .{});
        try out.flush();
        std.process.exit(2);
    }

    const cwd = std.Io.Dir.cwd();
    var reference: Run = .{};
    try collect(arena, &reference, try cwd.readFileAlloc(io, args[1], arena, .unlimited));
    if (!reference.done or reference.guest.items.len == 0) {
        try out.print("ct-check: the native reference run is incomplete\n", .{});
        try out.flush();
        std.process.exit(1);
    }

    try out.print("constant-time trace check ({d} traced calls per configuration)\n", .{reference.guest.items.len});
    var passed: usize = 0;
    var total: usize = 0;
    var i: usize = 2;
    while (i < args.len) : (i += 3) {
        var run: Run = .{};
        try collect(arena, &run, try cwd.readFileAlloc(io, args[i + 1], arena, .unlimited));
        try collect(arena, &run, try cwd.readFileAlloc(io, args[i + 2], arena, .unlimited));
        total += 1;
        if (try judge(out, args[i], reference.guest.items, &run)) passed += 1;
        for (run.diff.items) |line| try out.print("          {s}\n", .{line});
    }
    try out.print("ct-check: {d}/{d} configurations constant-time\n", .{ passed, total });
    try out.flush();
    if (passed != total) std.process.exit(1);
}
