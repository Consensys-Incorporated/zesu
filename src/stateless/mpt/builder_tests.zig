//! Sidecar tests for builder.zig. Expected roots are EELS
//! `merkle_patricia_trie.root` of a `Trie` holding the same pairs.

const std = @import("std");

const builder = @import("./builder.zig");
const KV = builder.KV;

fn hex32(comptime s: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

fn expectRoot(comptime expected: []const u8, items: []KV) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(hex32(expected), try builder.trieRoot(arena.allocator(), items));
}

// EELS root(Trie(secured=False)) with no entries.
test "trieRoot: no items is the empty trie root" {
    try expectRoot("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421", &.{});
}

// A lone leaf whose RLP exceeds 32 bytes is hashed as the root.
test "trieRoot: one item with a long value" {
    const value: [81]u8 = @splat('a');
    var kv = [_]KV{.{ .key = "A", .value = &value }};
    try expectRoot("07c3f9656877320718f279f7faef712659bfbefd02682951f443f314e2a6d125", &kv);
}

// The root node is hashed even when its RLP is under 32 bytes.
test "trieRoot: one item whose leaf is shorter than 32 bytes" {
    var kv = [_]KV{.{ .key = "k", .value = "v" }};
    try expectRoot("6675ca087d4e4344aa1348e54d5b39e1657b57287eb207107a04ffae79e88215", &kv);
}

// Extension "foo" into a branch holding a value and one embedded leaf.
test "trieRoot: a key that is a prefix of another" {
    var kv = [_]KV{
        .{ .key = "foo", .value = "bar" },
        .{ .key = "food", .value = "bass" },
    };
    try expectRoot("17beaa1648bafa633cda809c90c04af50fc8aed3cb40d16efbddee6fdf63c4c3", &kv);
}

test "trieRoot: shared prefix splitting into a branch with a value" {
    var kv = [_]KV{
        .{ .key = "doe", .value = "reindeer" },
        .{ .key = "dog", .value = "puppy" },
        .{ .key = "dogglesworth", .value = "cat" },
    };
    try expectRoot("8aad789dff2f538bca5d8ea56e8abe10f4c7ba3a5dea95fea4cd6e7c3a1168d3", &kv);
}

// Unsorted input: the root depends only on the set of pairs.
test "trieRoot: insertion order does not matter" {
    var kv = [_]KV{
        .{ .key = "do", .value = "verb" },
        .{ .key = "horse", .value = "stallion" },
        .{ .key = "doge", .value = "coin" },
        .{ .key = "dog", .value = "puppy" },
    };
    try expectRoot("5991bb8c6514148a29db676a14ac506cd2cd5775ace63c30a4fe457715e9ac84", &kv);
}

// Single-byte values below 0x80 are their own RLP; every child node is embedded.
test "trieRoot: one-byte values and embedded children" {
    var kv = [_]KV{
        .{ .key = "be", .value = "e" },
        .{ .key = "dog", .value = "puppy" },
        .{ .key = "bed", .value = "d" },
    };
    try expectRoot("3f67c7a47520f79faa29255d2d3c084a7a6df0453116ed7232ff10277a8be68b", &kv);
}

test "trieRoot: a branch value at an odd-length path" {
    var kv = [_]KV{
        .{ .key = "test", .value = "test" },
        .{ .key = "te", .value = "testy" },
    };
    try expectRoot("8452568af70d8d140f58d941338542f645fcca50094b20f3c3d8c3df49337928", &kv);
}

// Keys whose first nibble is zero.
test "trieRoot: binary keys with zero nibbles" {
    var kv = [_]KV{
        .{ .key = &.{ 0x00, 0x45 }, .value = &.{ 0x01, 0x23, 0x45, 0x67, 0x89 } },
        .{ .key = &.{ 0x45, 0x00 }, .value = &.{ 0x98, 0x76, 0x54, 0x32, 0x10 } },
    };
    try expectRoot("285505fcabe84badc8aa310e2aae17eddc7d120aabec8a476902c8184b3a3503", &kv);
}

// Transaction-trie shape: key rlp(Uint(i)) for i < 130 (so 0x80, single bytes 0x01..0x7f
// and two-byte 0x81xx keys mix), value 40 bytes of i.
test "trieRoot: transaction-trie keys rlp(index)" {
    var keys: [130][2]u8 = undefined;
    var values: [130][40]u8 = undefined;
    var kv: [130]KV = undefined;
    for (0..130) |i| {
        const b: u8 = @intCast(i);
        values[i] = @splat(b);
        const key: []const u8 = if (i == 0) blk: {
            keys[i][0] = 0x80;
            break :blk keys[i][0..1];
        } else if (i < 0x80) blk: {
            keys[i][0] = b;
            break :blk keys[i][0..1];
        } else blk: {
            keys[i] = .{ 0x81, b };
            break :blk keys[i][0..2];
        };
        kv[i] = .{ .key = key, .value = &values[i] };
    }
    try expectRoot("726981f49c0adb04ad96beaa6bc7fd34ebde21192dec50c2729e6590cf87e366", &kv);
}

// Storage-trie shape: EELS Trie(secured=True) with slot i (Bytes32) → U256(i), i in 1..20.
// trieRoot takes pre-hashed keys and RLP-encoded values.
test "trieRoot: secured storage trie of hashed slots" {
    var keys: [20][32]u8 = undefined;
    var values: [20][1]u8 = undefined;
    var kv: [20]KV = undefined;
    for (0..20) |i| {
        var slot: [32]u8 = @splat(0);
        slot[31] = @intCast(i + 1);
        keys[i] = builder.keccak256(&slot);
        values[i] = .{@intCast(i + 1)};
        kv[i] = .{ .key = &keys[i], .value = &values[i] };
    }
    try expectRoot("5ea431861f3a052ee605f18354ce9e656432298a78a0de963eb77dbfb3ec5996", &kv);
}
