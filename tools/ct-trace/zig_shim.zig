//! Thin C-callable wrapper compiled at each target `OptimizeMode` (`Debug`,
//! `ReleaseSafe`, `ReleaseFast`, `ReleaseSmall`) as a standalone object file
//! so `zig build ct-check` traces the exact machine code emitted for every
//! pure-Zig `decaf448` type and constant-time helper without cross-module inlining.

const decaf448 = @import("decaf448");

pub const CtKeyPair = extern struct {
    secret_key: [56]u8,
    public_key: [56]u8,
};

pub const CtOrderedPubkeys = extern struct {
    lo: [56]u8,
    hi: [56]u8,
};

pub export fn ct_zig_kp_from_seckey(out: *CtKeyPair, sk: *const [56]u8) callconv(.c) c_int {
    var kp = decaf448.KeyPair.fromSecretKey(sk.*) catch return -1;
    defer kp.zeroize();
    out.secret_key = kp.secret_key;
    out.public_key = kp.public_key;
    return 0;
}

pub export fn ct_zig_kp_from_seed_wide(out: *CtKeyPair, seed: *const [112]u8) callconv(.c) c_int {
    var kp = decaf448.KeyPair.fromSeedWide(seed.*) catch return -1;
    defer kp.zeroize();
    out.secret_key = kp.secret_key;
    out.public_key = kp.public_key;
    return 0;
}

pub export fn ct_zig_kp_validate(kp_in: *const CtKeyPair) callconv(.c) c_int {
    const kp: decaf448.KeyPair = .{
        .secret_key = kp_in.secret_key,
        .public_key = kp_in.public_key,
    };
    kp.validate() catch return -1;
    return 0;
}

pub export fn ct_zig_kp_tweak_add(
    out: *CtKeyPair,
    kp_in: *const CtKeyPair,
    tweak: *const [56]u8,
) callconv(.c) c_int {
    const kp: decaf448.KeyPair = .{
        .secret_key = kp_in.secret_key,
        .public_key = kp_in.public_key,
    };
    var tweaked = kp.tweakAdd(tweak.*) catch return -1;
    defer tweaked.zeroize();
    out.secret_key = tweaked.secret_key;
    out.public_key = tweaked.public_key;
    return 0;
}

pub export fn ct_zig_kp_eql(a: *const CtKeyPair, b: *const CtKeyPair) callconv(.c) c_int {
    const kpa: decaf448.KeyPair = .{ .secret_key = a.secret_key, .public_key = a.public_key };
    const kpb: decaf448.KeyPair = .{ .secret_key = b.secret_key, .public_key = b.public_key };
    return @intFromBool(kpa.eql(kpb));
}

pub export fn ct_zig_kp_select(
    out: *CtKeyPair,
    a: *const CtKeyPair,
    b: *const CtKeyPair,
    cond: u8,
) callconv(.c) void {
    const kpa: decaf448.KeyPair = .{ .secret_key = a.secret_key, .public_key = a.public_key };
    const kpb: decaf448.KeyPair = .{ .secret_key = b.secret_key, .public_key = b.public_key };
    var sel = decaf448.KeyPair.ctSelect(kpa, kpb, @truncate(cond));
    defer sel.zeroize();
    out.secret_key = sel.secret_key;
    out.public_key = sel.public_key;
}

pub export fn ct_zig_kp_cond_swap(a: *CtKeyPair, b: *CtKeyPair, swap: u8) callconv(.c) void {
    var kpa: decaf448.KeyPair = .{ .secret_key = a.secret_key, .public_key = a.public_key };
    defer kpa.zeroize();
    var kpb: decaf448.KeyPair = .{ .secret_key = b.secret_key, .public_key = b.public_key };
    defer kpb.zeroize();
    decaf448.KeyPair.ctCondSwap(&kpa, &kpb, @truncate(swap));
    a.secret_key = kpa.secret_key;
    a.public_key = kpa.public_key;
    b.secret_key = kpb.secret_key;
    b.public_key = kpb.public_key;
}

pub export fn ct_zig_scalar_select(
    out: *[56]u8,
    a: *const [56]u8,
    b: *const [56]u8,
    cond: u8,
) callconv(.c) c_int {
    var sa = decaf448.Scalar.fromBytesCanonical(a.*) catch return -1;
    defer sa.zeroize();
    var sb = decaf448.Scalar.fromBytesCanonical(b.*) catch return -1;
    defer sb.zeroize();
    var sel = decaf448.Scalar.ctSelect(sa, sb, @truncate(cond));
    defer sel.zeroize();
    out.* = sel.toBytes();
    return 0;
}

pub export fn ct_zig_element_select(
    out: *[56]u8,
    a: *const [56]u8,
    b: *const [56]u8,
    cond: u8,
) callconv(.c) c_int {
    var ea = decaf448.Element.decode(a.*) catch return -1;
    defer ea.zeroize();
    var eb = decaf448.Element.decode(b.*) catch return -1;
    defer eb.zeroize();
    var sel = decaf448.Element.ctSelect(ea, eb, @truncate(cond));
    defer sel.zeroize();
    out.* = sel.encode();
    return 0;
}

pub export fn ct_zig_ct_eql56(a: *const [56]u8, b: *const [56]u8) callconv(.c) c_int {
    return @intFromBool(decaf448.ctEql56(a.*, b.*));
}

pub export fn ct_zig_ct_is_zero56(a: *const [56]u8) callconv(.c) c_int {
    return @intFromBool(decaf448.ctIsZero56(a.*));
}

pub export fn ct_zig_ct_select56(
    out: *[56]u8,
    a: *const [56]u8,
    b: *const [56]u8,
    cond: u8,
) callconv(.c) void {
    out.* = decaf448.ctSelect56(a, b, @truncate(cond));
}

pub export fn ct_zig_order_pubkeys(
    out: *CtOrderedPubkeys,
    a: *const [56]u8,
    b: *const [56]u8,
) callconv(.c) void {
    const ordered = decaf448.orderPublicKeys(a.*, b.*);
    out.lo = ordered.lo;
    out.hi = ordered.hi;
}

pub export fn ct_zig_sort_pubkeys(pubkeys_ptr: [*][56]u8, len: usize) callconv(.c) void {
    decaf448.sortPublicKeys(pubkeys_ptr[0..len]);
}
