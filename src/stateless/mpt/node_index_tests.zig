const std = @import("std");
const NodeIndex = @import("node_index.zig").NodeIndex;

fn hashOf(first_word: u64, tail: u8) [32]u8 {
    var h: [32]u8 = @splat(tail);
    std.mem.writeInt(u64, h[0..8], first_word, .little);
    return h;
}

test "NodeIndex: an empty index finds nothing" {
    var index = NodeIndex.init(std.testing.allocator);
    defer index.deinit();
    try std.testing.expectEqual(@as(usize, 0), index.count());
    try std.testing.expectEqual(@as(?[]const u8, null), index.get(&hashOf(0, 0)));
    try std.testing.expectEqual(@as(?[]const u8, null), index.get(&hashOf(7, 1)));
}

test "NodeIndex: every entry is found while the table grows, absent hashes are not" {
    var index = NodeIndex.init(std.testing.allocator);
    defer index.deinit();
    var prng = std.Random.DefaultPrng.init(0x1dec);
    const rand = prng.random();

    const n = 3000;
    const hashes = try std.testing.allocator.alloc([32]u8, n);
    defer std.testing.allocator.free(hashes);
    const bytes = try std.testing.allocator.alloc(u8, n);
    defer std.testing.allocator.free(bytes);

    for (hashes, 0..) |*h, i| {
        rand.bytes(h);
        // Crowd the table: few distinct start slots, so probe runs are long and wrap.
        h[0] = @intCast(i % 3);
        h[1] = 0xff;
        try index.put(h.*, bytes[i..][0..1]);
        try std.testing.expectEqual(i + 1, index.count());
        try std.testing.expect(2 * index.count() <= index.slot_count);
        if (i % 97 == 0) {
            for (hashes[0 .. i + 1], 0..) |*seen, j| {
                try std.testing.expectEqual(bytes[j..].ptr, index.get(seen).?.ptr);
            }
        }
    }
    for (hashes, 0..) |*h, j| try std.testing.expectEqual(bytes[j..].ptr, index.get(h).?.ptr);

    // Hashes that differ from a stored one in a single byte, at every position.
    for (hashes[0..200]) |h| {
        for (0..32) |pos| {
            var other = h;
            other[pos] ^= 0x10;
            try std.testing.expectEqual(@as(?[]const u8, null), index.get(&other));
        }
    }

    var it = index.valueIterator();
    var seen: usize = 0;
    while (it.next()) |v| : (seen += 1) try std.testing.expectEqual(bytes[seen..].ptr, v.ptr);
    try std.testing.expectEqual(@as(usize, n), seen);
}

test "NodeIndex: hashes sharing their first word are told apart" {
    var index = NodeIndex.init(std.testing.allocator);
    defer index.deinit();
    const nodes = [_][]const u8{ "a", "b", "c" };
    for (nodes, 0..) |node, i| try index.put(hashOf(0xdead_beef_0000_0001, @intCast(i)), node);
    for (nodes, 0..) |node, i| {
        try std.testing.expectEqual(node.ptr, index.get(&hashOf(0xdead_beef_0000_0001, @intCast(i))).?.ptr);
    }
    try std.testing.expectEqual(@as(?[]const u8, null), index.get(&hashOf(0xdead_beef_0000_0001, 3)));
}

test "NodeIndex: a hash whose first word is zero is stored and found" {
    var index = NodeIndex.init(std.testing.allocator);
    defer index.deinit();
    try index.put(hashOf(0, 0), "zero");
    try index.put(hashOf(0, 1), "one");
    try std.testing.expectEqualStrings("zero", index.get(&hashOf(0, 0)).?);
    try std.testing.expectEqualStrings("one", index.get(&hashOf(0, 1)).?);
    try std.testing.expectEqual(@as(?[]const u8, null), index.get(&hashOf(0, 2)));
}

test "NodeIndex: putting a hash again replaces its bytes and adds no entry" {
    var index = NodeIndex.init(std.testing.allocator);
    defer index.deinit();
    const first: []const u8 = "first";
    const second: []const u8 = "second";
    try index.put(hashOf(5, 5), first);
    try index.put(hashOf(6, 6), "other");
    try index.put(hashOf(5, 5), second);
    try std.testing.expectEqual(@as(usize, 2), index.count());
    try std.testing.expectEqual(second.ptr, index.get(&hashOf(5, 5)).?.ptr);
    try std.testing.expectEqualStrings("other", index.get(&hashOf(6, 6)).?);
}

test "NodeIndex: ensureTotalCapacity sizes the table once" {
    var index = NodeIndex.init(std.testing.allocator);
    defer index.deinit();
    try index.ensureTotalCapacity(1000);
    const slots = index.slots;
    try std.testing.expectEqual(@as(usize, 2048), index.slot_count);
    for (0..1000) |i| {
        const e = index.addOneAssumeCapacity();
        e.hash = hashOf(i *% 0x9e37_79b9_7f4a_7c15, 9);
        e.bytes = "n";
        index.linkLast();
    }
    try std.testing.expectEqual(slots, index.slots);
    try std.testing.expectEqual(@as(usize, 1000), index.count());
}
