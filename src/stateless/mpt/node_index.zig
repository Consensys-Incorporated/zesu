//! Hash → node-bytes index for trie nodes.
//!
//! Entries live in insertion order in one array; an open-addressing table of 64-bit
//! slots refers to them. A slot holds the entry's number plus one in its low half and
//! the upper half of the hash's first word in its high half, so a probe reads one word
//! and touches an entry only when that half matches. The table is kept at most half
//! full. Keys are keccak256 outputs, so their first word is used as the hash.

const std = @import("std");

pub const NodeIndex = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayListUnmanaged(Entry) = .empty,
    /// Always readable at `[0..mask + 1]`; points at `no_slots` until the first insert.
    slots: [*]u64 = @constCast(&no_slots),
    mask: u64 = 0,
    /// Allocated length of `slots`; 0 while it points at `no_slots`.
    slot_count: usize = 0,

    pub const Entry = struct {
        hash: [32]u8 align(8),
        bytes: []const u8,
    };

    const no_slots = [1]u64{0};
    const min_slots = 16;

    pub fn init(allocator: std.mem.Allocator) NodeIndex {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *NodeIndex) void {
        if (self.slot_count != 0) self.allocator.free(self.slots[0..self.slot_count]);
        self.entries.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn count(self: *const NodeIndex) usize {
        return self.entries.items.len;
    }

    /// Room for `n` entries in total without another allocation.
    pub fn ensureTotalCapacity(self: *NodeIndex, n: usize) !void {
        try self.entries.ensureTotalCapacity(self.allocator, n);
        if (n * 2 > self.slot_count) try self.resize(n);
    }

    /// The node stored under `hash`, read in place.
    pub inline fn get(self: *const NodeIndex, hash: *const [32]u8) ?[]const u8 {
        const w0 = word(hash, 0);
        var i = w0 & self.mask;
        while (true) : (i = (i + 1) & self.mask) {
            const slot = self.slots[i];
            if (slot == 0) return null;
            if ((slot ^ w0) >> 32 != 0) continue;
            const e = &self.entries.items[@as(u32, @truncate(slot)) - 1];
            if (sameHash(&e.hash, hash)) return e.bytes;
        }
    }

    /// Stores `bytes` under `hash`, replacing an entry with the same hash.
    pub fn put(self: *NodeIndex, hash: [32]u8, bytes: []const u8) !void {
        try self.ensureUnusedCapacity();
        const e = self.addOneAssumeCapacity();
        e.hash = hash;
        e.bytes = bytes;
        self.linkLast();
    }

    /// Room for one more entry.
    pub fn ensureUnusedCapacity(self: *NodeIndex) !void {
        const n = self.entries.items.len + 1;
        try self.entries.ensureUnusedCapacity(self.allocator, 1);
        if (n * 2 > self.slot_count) try self.resize(n);
    }

    /// A new last entry for the caller to fill in; `linkLast` then makes it findable.
    pub fn addOneAssumeCapacity(self: *NodeIndex) *Entry {
        return self.entries.addOneAssumeCapacity();
    }

    /// Enters the last entry in the table. If its hash is already present, the earlier
    /// entry takes its bytes and the last entry is dropped.
    pub fn linkLast(self: *NodeIndex) void {
        const items = self.entries.items;
        const last = &items[items.len - 1];
        const w0 = word(&last.hash, 0);
        var i = w0 & self.mask;
        while (true) : (i = (i + 1) & self.mask) {
            const slot = self.slots[i];
            if (slot == 0) break;
            if ((slot ^ w0) >> 32 != 0) continue;
            const e = &items[@as(u32, @truncate(slot)) - 1];
            if (sameHash(&e.hash, &last.hash)) {
                e.bytes = last.bytes;
                self.entries.items.len -= 1;
                return;
            }
        }
        self.slots[i] = slotFor(w0, items.len);
    }

    pub const ValueIterator = struct {
        entries: []const Entry,
        pos: usize = 0,

        pub fn next(self: *ValueIterator) ?*const []const u8 {
            if (self.pos == self.entries.len) return null;
            self.pos += 1;
            return &self.entries[self.pos - 1].bytes;
        }
    };

    pub fn valueIterator(self: *const NodeIndex) ValueIterator {
        return .{ .entries = self.entries.items };
    }

    inline fn word(hash: *const [32]u8, comptime n: usize) u64 {
        return std.mem.readInt(u64, hash[8 * n ..][0..8], .little);
    }

    inline fn sameHash(a: *align(8) const [32]u8, b: *const [32]u8) bool {
        const aw: *const [4]u64 = @ptrCast(a);
        return ((aw[0] ^ word(b, 0)) | (aw[1] ^ word(b, 1)) | (aw[2] ^ word(b, 2)) | (aw[3] ^ word(b, 3))) == 0;
    }

    inline fn slotFor(w0: u64, number: usize) u64 {
        return (w0 >> 32 << 32) | @as(u32, @intCast(number));
    }

    /// Replaces the table with one at least twice `n` slots long and re-enters every entry.
    fn resize(self: *NodeIndex, n: usize) !void {
        const len = @max(min_slots, std.math.ceilPowerOfTwo(usize, n * 2) catch return error.OutOfMemory);
        const new_slots = try self.allocator.alloc(u64, len);
        @memset(new_slots, 0);
        if (self.slot_count != 0) self.allocator.free(self.slots[0..self.slot_count]);
        self.slots = new_slots.ptr;
        self.slot_count = len;
        self.mask = len - 1;
        // Entries are distinct, so each goes to the first free slot of its probe run.
        for (self.entries.items, 1..) |*e, number| {
            const w0 = word(&e.hash, 0);
            var i = w0 & self.mask;
            while (self.slots[i] != 0) i = (i + 1) & self.mask;
            self.slots[i] = slotFor(w0, number);
        }
    }
};
