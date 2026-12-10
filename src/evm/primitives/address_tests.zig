const std = @import("std");
const primitives = @import("main.zig");

const Address = primitives.Address;
const AddressContext = primitives.AddressContext;
const AlignedAddr = primitives.AlignedAddr;
const AlignedAddrContext = primitives.AlignedAddrContext;

const n = 4096;

/// Bytes each shape varies, for i < 4096 — a mixer can be blind to one chunk while
/// handling the others:
///
///   tail, prefixed_tail   18-19  -> hi (the latter over a 0xAB background)
///   lo_high_bits           6-7   -> top of lo, low 48 bits zero
///   mid_word               8-9   -> mid
///   head_only              2-3   -> low half of lo
///
/// `lo_high_bits` earns the second multiply in `mix64`: a lone multiply can't carry
/// entropy downwards, so it puts all 4096 keys in one bucket. Don't move it to
/// addr[8..16] — that drops the entropy into bits 0-15 and the shape stops
/// discriminating. `mid_word` is what covers `mid`.
const Shape = enum { tail, prefixed_tail, lo_high_bits, mid_word, head_only };

fn shapedAddress(shape: Shape, i: usize) Address {
    var addr: Address = [_]u8{0} ** 20;
    switch (shape) {
        // 0x00..00_0001_00000000_00000000_000000XX
        .tail => {
            addr[9] = 1;
            std.mem.writeInt(u32, addr[16..20], @intCast(i), .big);
        },
        // a ground-out CREATE2 prefix over a sequential tail
        .prefixed_tail => {
            @memset(addr[0..16], 0xAB);
            std.mem.writeInt(u32, addr[16..20], @intCast(i), .big);
        },
        .lo_high_bits => std.mem.writeInt(u64, addr[6..14], @intCast(i), .little),
        .mid_word => std.mem.writeInt(u64, addr[8..16], @intCast(i), .little),
        .head_only => std.mem.writeInt(u32, addr[0..4], @intCast(i), .big),
    }
    return addr;
}

// Guards the property `AddressContext` exists for: addresses that share a long prefix
// must still spread across buckets.
test "address hash spreads prefix-sharing addresses across buckets" {
    // Zig's HashMap takes the bucket from `hash & mask` and the fingerprint from
    // `hash >> 57`, so check the low bits specifically, not just that the full u64s differ.
    const mask: u64 = n - 1;
    for (std.enums.values(Shape)) |shape| {
        var seen = [_]bool{false} ** n;
        var distinct_buckets: usize = 0;
        for (0..n) |i| {
            const bucket = AddressContext.hash(.{}, shapedAddress(shape, i)) & mask;
            if (!seen[bucket]) {
                seen[bucket] = true;
                distinct_buckets += 1;
            }
        }
        // A random hash fills ~63% of n buckets by the coupon-collector bound.
        try std.testing.expect(distinct_buckets > n / 2);
    }
}

// `AlignedAddrMap` relies on this to keep `AddressContext`'s spread (and bucket order).
test "AlignedAddrContext hashes and compares like AddressContext" {
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const rand = prng.random();
    for (0..1024) |_| {
        var a: Address = undefined;
        var b: Address = undefined;
        rand.bytes(&a);
        b = a;
        b[rand.uintLessThan(usize, 20)] ^= @as(u8, 1) << rand.int(u3);

        try std.testing.expectEqual(
            AddressContext.hash(.{}, a),
            AlignedAddrContext.hash(.{}, AlignedAddr.of(a)),
        );
        try std.testing.expect(AlignedAddrContext.eql(.{}, AlignedAddr.of(a), AlignedAddr.of(a)));
        try std.testing.expect(!AlignedAddrContext.eql(.{}, AlignedAddr.of(a), AlignedAddr.of(b)));
    }
    for (std.enums.values(Shape)) |shape| {
        for (0..n) |i| {
            const a = shapedAddress(shape, i);
            try std.testing.expectEqual(
                AddressContext.hash(.{}, a),
                AlignedAddrContext.hash(.{}, AlignedAddr.of(a)),
            );
        }
    }
}

test "AlignedAddrMap round trip" {
    var map = primitives.AlignedAddrMap(u32).init(std.testing.allocator);
    defer map.deinit();

    for (0..n) |i| {
        const r = try map.getOrPut(shapedAddress(.prefixed_tail, i));
        try std.testing.expect(!r.found_existing);
        try std.testing.expectEqualSlices(u8, &shapedAddress(.prefixed_tail, i), r.key_ptr);
        r.value_ptr.* = @intCast(i);
    }
    try std.testing.expectEqual(@as(usize, n), map.count());

    const again = try map.getOrPut(shapedAddress(.prefixed_tail, 7));
    try std.testing.expect(again.found_existing);
    try std.testing.expectEqual(@as(u32, 7), again.value_ptr.*);

    try map.put(shapedAddress(.prefixed_tail, 7), 70);
    try std.testing.expectEqual(@as(?u32, 70), map.get(shapedAddress(.prefixed_tail, 7)));
    try std.testing.expect(map.contains(shapedAddress(.prefixed_tail, 8)));
    try std.testing.expect(!map.contains(shapedAddress(.tail, 8)));

    const kv = map.fetchRemove(shapedAddress(.prefixed_tail, 9)).?;
    try std.testing.expectEqualSlices(u8, &shapedAddress(.prefixed_tail, 9), &kv.key);
    try std.testing.expectEqual(@as(u32, 9), kv.value);
    try std.testing.expect(map.remove(shapedAddress(.prefixed_tail, 10)));
    try std.testing.expect(!map.remove(shapedAddress(.prefixed_tail, 10)));
    try std.testing.expectEqual(@as(?*u32, null), map.getPtr(shapedAddress(.prefixed_tail, 9)));

    // Every key the iterator hands out is a stored address with its own value.
    var seen: usize = 0;
    var it = map.iterator();
    while (it.next()) |e| : (seen += 1) {
        const i = std.mem.readInt(u32, e.key_ptr[16..20], .big);
        try std.testing.expectEqual(if (i == 7) @as(u32, 70) else i, e.value_ptr.*);
    }
    try std.testing.expectEqual(@as(usize, n - 2), seen);
}
