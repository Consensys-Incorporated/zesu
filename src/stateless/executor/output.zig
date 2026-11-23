//! Post-execution commitments: state root (witness delta via computeStateRootFromJournal, or
//! from scratch via computeStateRoot), receipts/transactions roots and the logs hash.
const std = @import("std");
const primitives = @import("primitives");

const types = @import("executor_types");
const rlp = @import("./rlp_encode.zig");
const mpt_builder = @import("mpt").builder;
const mpt = @import("mpt");
const ScratchArena = @import("./scratch_arena.zig");

// ─── Logs hash ────────────────────────────────────────────────────────────────

/// Compute logsHash: keccak256 of the RLP-encoded list of all logs across all transactions.
/// Each log is encoded as RLP([address, [topic1, ...], data]).
pub fn computeLogsHash(alloc: std.mem.Allocator, receipts: []const types.Receipt) ![32]u8 {
    var log_items = std.ArrayListUnmanaged([]const u8).empty;
    defer log_items.deinit(alloc);

    for (receipts) |receipt| {
        for (receipt.logs) |log| {
            // topics list
            var topic_items = std.ArrayListUnmanaged([]const u8).empty;
            defer topic_items.deinit(alloc);
            for (log.topics) |t| try topic_items.append(alloc, try rlp.encodeBytes(alloc, &t));
            const topics_enc = try rlp.encodeList(alloc, topic_items.items);

            // log = [address, topics_list, data]
            const log_parts = [_][]const u8{
                try rlp.encodeBytes(alloc, &log.address),
                topics_enc,
                try rlp.encodeBytes(alloc, log.data),
            };
            try log_items.append(alloc, try rlp.encodeList(alloc, &log_parts));
        }
    }

    const logs_rlp = try rlp.encodeList(alloc, log_items.items);
    return rlp.keccak256(logs_rlp);
}

// ─── Trie root computations ───────────────────────────────────────────────────

/// txRoot: transactions trie, keys = RLP(index), values = typed tx bytes.
pub fn computeTxRoot(
    alloc: std.mem.Allocator,
    txs: []const types.TxInput,
    chain_id: u64,
) ![32]u8 {
    if (txs.len == 0) return mpt_builder.EMPTY_TRIE_HASH;
    var items = try alloc.alloc(mpt_builder.KV, txs.len);
    for (txs, 0..) |*tx, i| {
        items[i].key = try rlpIndex(alloc, i);
        items[i].value = encodeTxBytes(alloc, tx, chain_id, null, null, null) catch
            try alloc.dupe(u8, &.{});
    }
    return mpt_builder.trieRoot(alloc, items);
}

/// Compute the transactions trie root from raw transaction bytes.
/// key[i] = RLP(i), value[i] = raw_txs[i] (already wire-encoded).
pub fn computeRawTxRoot(
    alloc: std.mem.Allocator,
    raw_txs: []const []const u8,
) ![32]u8 {
    if (raw_txs.len == 0) return mpt_builder.EMPTY_TRIE_HASH;
    const items = try alloc.alloc(mpt_builder.KV, raw_txs.len);
    for (raw_txs, 0..) |raw_tx, i| {
        items[i].key = try rlpIndex(alloc, i);
        items[i].value = raw_tx;
    }
    return mpt_builder.trieRoot(alloc, items);
}

/// receiptsRoot: receipts trie, keys = RLP(index), values = typed receipt RLP.
pub fn computeReceiptsRoot(
    alloc: std.mem.Allocator,
    receipts: []const types.Receipt,
) ![32]u8 {
    if (receipts.len == 0) return mpt_builder.EMPTY_TRIE_HASH;
    var items = try alloc.alloc(mpt_builder.KV, receipts.len);
    for (receipts, 0..) |receipt, i| {
        items[i].key = try rlpIndex(alloc, i);
        items[i].value = try encodeReceiptRlp(alloc, receipt);
    }
    return mpt_builder.trieRoot(alloc, items);
}

/// stateRoot for stateless execution, read from the journal's post-block state: batch-applies
/// all account changes in one sorted pass, visiting each shared branch node exactly once.
///
/// `evm_state` is the journal's account map after the last transaction, withdrawals and
/// system calls. `witness_db` is the WitnessDatabase: it supplies pre-state storage roots and
/// the witness-proven original accounts, so accounts the block left unchanged are skipped.
pub fn computeStateRootFromJournal(
    alloc: std.mem.Allocator,
    pre_state_root: [32]u8,
    evm_state: anytype,
    spec: primitives.SpecId,
    index: *const mpt.NodeIndex,
    witness_db: anytype,
) ![32]u8 {
    const total = evm_state.count();
    if (total == 0) return pre_state_root;

    // Every encoding and trie node built here is scratch: only the root hash outlives this
    // call, and batchUpdateIndexed never writes to `index`. One arena reclaims them all.
    var scratch_arena = ScratchArena.init(alloc);
    defer scratch_arena.deinit();
    const scratch = scratch_arena.allocator();

    const eip161 = primitives.isEnabledIn(spec, .spurious_dragon);
    const amsterdam = primitives.isEnabledIn(spec, .amsterdam);

    const changes = try scratch.alloc(mpt.BatchChange, total);
    var n: usize = 0;

    var it = evm_state.iterator();
    while (it.next()) |entry| {
        const addr = entry.key_ptr.*;
        const account = entry.value_ptr;
        const status = account.status;

        // Loaded as non-existent and never touched: nothing to write.
        if (status.loaded_as_not_existing and !status.touched) continue;

        const original = witness_db.originalAccount(addr);
        const pre_storage_root: ?[32]u8 = if (original) |o| o.storage_root else null;

        var nonce = account.info.nonce;
        var code_hash: [32]u8 = account.info.code_hash;
        var storage_root: [32]u8 = undefined;
        if (status.self_destructed) {
            // EIP-8246 (Amsterdam+): SELFDESTRUCT no longer burns. The account is cleared
            // but keeps a non-zero balance; before that, and with a zero balance, it is removed.
            if (!(amsterdam and account.info.balance != 0)) {
                changes[n] = .{ .key = mpt_builder.keccak256(&addr), .value = null };
                n += 1;
                continue;
            }
            nonce = 0;
            code_hash = KECCAK_EMPTY;
            storage_root = pre_storage_root orelse mpt_builder.EMPTY_TRIE_HASH;
        } else {
            const storage = try journalStorageRoot(scratch, account, pre_storage_root, index);
            storage_root = storage.root;
            // EIP-161 (Spurious Dragon+): an empty account leaves the state. One that existed
            // and was touched loses its leaf; one that was only read keeps it.
            // TODO(EIP-8253): `storage.changed` counts only this block's changed slots, and
            // EIP-161 emptiness ignores storage. The term can only differ from EIP-161 for
            // a nonce-0, code-less account with storage; drop it once EIP-8253 retires them.
            if (eip161 and nonce == 0 and account.info.balance == 0 and
                std.mem.eql(u8, &code_hash, &KECCAK_EMPTY) and storage.changed == 0)
            {
                if (status.touched and !status.loaded_as_not_existing) {
                    changes[n] = .{ .key = mpt_builder.keccak256(&addr), .value = null };
                    n += 1;
                }
                continue;
            }
        }

        const has_code = !std.mem.eql(u8, &code_hash, &KECCAK_EMPTY);
        const is_empty = nonce == 0 and account.info.balance == 0 and !has_code and
            std.mem.eql(u8, &storage_root, &mpt_builder.EMPTY_TRIE_HASH);

        // An account the block left as the witness proved it needs no trie update: re-encoding
        // it would only rebuild its path and re-hash witness nodes whose hashes are known.
        if (original) |o| {
            if (o.unchangedBy(nonce, account.info.balance, code_hash, storage_root, is_empty)) continue;
        }

        changes[n] = .{
            .key = mpt_builder.keccak256(&addr),
            .value = if (is_empty)
                null
            else
                try encodeAccountRlp(scratch, nonce, account.info.balance, storage_root, code_hash),
        };
        n += 1;
    }

    return mpt.batchUpdateIndexed(scratch, pre_state_root, try sortChanges(scratch, changes[0..n]), index);
}

/// Storage root of a journal account after the block, and how many of its slots the block
/// changed. With a pre-state root the changed slots are applied to it in one sorted pass (a
/// zero value deletes); without one the trie is built from the non-zero changed slots.
/// A created or wiped account takes every non-zero slot as changed.
/// `alloc` must be an arena-like scratch allocator (see sortChanges): nothing allocated here is freed.
fn journalStorageRoot(
    alloc: std.mem.Allocator,
    account: anytype,
    pre_storage_root: ?[32]u8,
    index: *const mpt.NodeIndex,
) !struct { root: [32]u8, changed: usize } {
    const fresh_storage = account.status.created or account.status.storage_wiped;
    const loaded = account.storage.count();
    var n: usize = 0;
    var changes: []mpt.BatchChange = &.{};
    if (loaded != 0) {
        changes = try alloc.alloc(mpt.BatchChange, loaded);
        var it = account.storage.iterator();
        while (it.next()) |entry| {
            const present: u256 = entry.value_ptr.present_value;
            if (if (fresh_storage) present == 0 else present == entry.value_ptr.pre_block_value) continue;
            var slot_key: [32]u8 = undefined;
            primitives.writeBe(u256, &slot_key, entry.key_ptr.*);
            const val_enc: ?[]const u8 = if (present == 0) null else blk: {
                const out = try alloc.alloc(u8, uintRlpLen(present));
                _ = writeUintRlp(out, present);
                break :blk out;
            };
            changes[n] = .{ .key = mpt.keccak256(&slot_key), .value = val_enc };
            n += 1;
        }
    }

    if (pre_storage_root) |old_root| {
        if (n == 0) return .{ .root = old_root, .changed = 0 };
        const root = try mpt.batchUpdateIndexed(alloc, old_root, try sortChanges(alloc, changes[0..n]), index);
        return .{ .root = root, .changed = n };
    }

    const items = try alloc.alloc(mpt_builder.KV, n);
    var i: usize = 0;
    for (changes[0..n]) |*c| {
        const value = c.value orelse continue;
        items[i] = .{ .key = &c.key, .value = value };
        i += 1;
    }
    return .{ .root = try mpt_builder.trieRoot(alloc, items[0..i]), .changed = n };
}

/// Orders changes by key, as std.mem.lessThan does. The keys are hashes, so the leading
/// eight bytes, read as one big-endian word, almost always decide.
fn changeKeyLessThan(_: void, a: mpt.BatchChange, b: mpt.BatchChange) bool {
    const x = std.mem.readInt(u64, a.key[0..8], .big);
    const y = std.mem.readInt(u64, b.key[0..8], .big);
    if (x != y) return x < y;
    return std.mem.lessThan(u8, &a.key, &b.key);
}

/// Largest bucket sortChanges finishes with an insertion sort.
const max_insertion_bucket = 64;

/// Sorts changes by key, stably. The keys are hashes, spread evenly over their first byte:
/// a counting pass on that byte leaves buckets of a few changes for an insertion sort.
/// One byte is cheap to grind (about 256 tries per key), so a block can force many changes into
/// one bucket; a bucket over `max_insertion_bucket` goes to std.mem.sort instead, which keeps
/// the worst case O(n log n) rather than O(n^2).
/// Returns the sorted changes, which may live in a new buffer from `alloc`.
///
/// Allocator contract: that buffer is never freed here, so `alloc` must be an arena (or
/// equivalent) that reclaims everything at once. Both callers pass the ScratchArena that
/// computeStateRootDelta scopes to one batch; a general-purpose or free-list allocator
/// would leak one buffer per call.
pub fn sortChanges(alloc: std.mem.Allocator, changes: []mpt.BatchChange) ![]mpt.BatchChange {
    if (changes.len <= 32) {
        std.sort.insertion(mpt.BatchChange, changes, {}, changeKeyLessThan);
        return changes;
    }
    var start: [257]u32 = @splat(0);
    for (changes) |*c| start[@as(usize, c.key[0]) + 1] += 1;
    for (1..257) |i| start[i] += start[i - 1];
    const sorted = try alloc.alloc(mpt.BatchChange, changes.len);
    var next: [256]u32 = start[0..256].*;
    for (changes) |*c| {
        sorted[next[c.key[0]]] = c.*;
        next[c.key[0]] += 1;
    }
    for (0..256) |b| {
        const bucket = sorted[start[b]..start[b + 1]];
        if (bucket.len > max_insertion_bucket)
            std.mem.sort(mpt.BatchChange, bucket, {}, changeKeyLessThan)
        else if (bucket.len > 1)
            std.sort.insertion(mpt.BatchChange, bucket, {}, changeKeyLessThan);
    }
    return sorted;
}

/// stateRoot: state trie, keys = keccak256(address), values = account RLP.
/// `pool` is the MPT witness node pool; used for accounts whose `pre_storage_root` is set.
/// Pass `&.{}` (empty slice) when no witness is available (all roots built from scratch).
pub fn computeStateRoot(
    alloc: std.mem.Allocator,
    alloc_map: std.AutoHashMapUnmanaged(types.Address, types.AllocAccount),
    pool: []const []const u8,
) ![32]u8 {
    const count = alloc_map.count();
    if (count == 0) return mpt_builder.EMPTY_TRIE_HASH;
    var items = try alloc.alloc(mpt_builder.KV, count);
    var it = alloc_map.iterator();
    var i: usize = 0;
    while (it.next()) |entry| {
        const addr = entry.key_ptr.*;
        const acct = entry.value_ptr.*;
        // key = keccak256(address)
        const key = try alloc.dupe(u8, &mpt_builder.keccak256(&addr));
        // storage trie root
        const storage_root = try computeStorageRoot(alloc, acct, pool);
        // code hash
        const code_hash: [32]u8 = acct.code_hash orelse
            if (acct.code.len > 0) mpt_builder.keccak256(acct.code) else KECCAK_EMPTY;
        // account RLP: [nonce, balance, storageRoot, codeHash]
        const value = try encodeAccountRlp(alloc, acct.nonce, acct.balance, storage_root, code_hash);
        items[i] = .{ .key = key, .value = value };
        i += 1;
    }
    return mpt_builder.trieRoot(alloc, items);
}

/// Scratch-build storage root from all non-zero slots (no witness pool needed).
fn computeStorageRootScratch(alloc: std.mem.Allocator, account: types.AllocAccount) ![32]u8 {
    const storage = account.storage;
    const count = storage.count();
    if (count == 0) return mpt_builder.EMPTY_TRIE_HASH;
    var items = try alloc.alloc(mpt_builder.KV, count);
    var it = storage.iterator();
    var i: usize = 0;
    while (it.next()) |entry| {
        if (entry.value_ptr.* == 0) continue;
        var slot_key: [32]u8 = undefined;
        primitives.writeBe(u256, &slot_key, entry.key_ptr.*);
        items[i].key = try alloc.dupe(u8, &mpt_builder.keccak256(&slot_key));
        items[i].value = try rlp.encodeU256(alloc, entry.value_ptr.*);
        i += 1;
    }
    return mpt_builder.trieRoot(alloc, items[0..i]);
}

/// Storage root for computeStateRoot: delta-updates `pre_storage_root` through the
/// witness node pool when set, else builds from scratch.
fn computeStorageRoot(
    alloc: std.mem.Allocator,
    account: types.AllocAccount,
    pool: []const []const u8,
) ![32]u8 {
    if (account.pre_storage_root) |old_root| {
        var root = old_root;
        var extra = std.ArrayListUnmanaged([]const u8).empty;
        defer extra.deinit(alloc);
        var it = account.storage.iterator();
        while (it.next()) |entry| {
            var slot_key: [32]u8 = undefined;
            primitives.writeBe(u256, &slot_key, entry.key_ptr.*);
            try mpt.updateStorageChained(alloc, &root, slot_key, entry.value_ptr.*, pool, &extra);
        }
        return root;
    }
    return computeStorageRootScratch(alloc, account);
}

/// RLP prefix of a 32-byte string (0x80 + 32), and the encoded size of one.
const hash_prefix: u8 = 0xa0;
const hash_rlp_len = 33;
/// RLP list prefix for a payload of 56..255 bytes: 0xf7 + 1 length byte, then that byte.
const list_long_1: u8 = 0xf8;
const account_header_len = 2;
/// Account payload bounds: nonce and balance each 1 byte (zero) up to 9 (u64) and 33 (u256)
/// bytes, plus two encoded hashes. Both bounds must sit in the one-length-byte list range.
const account_payload_min = 1 + 1 + 2 * hash_rlp_len;
const account_payload_max = 9 + 33 + 2 * hash_rlp_len;
comptime {
    std.debug.assert(account_payload_min > 55 and account_payload_max <= 255);
}

pub fn encodeAccountRlp(
    alloc: std.mem.Allocator,
    nonce: u64,
    balance: u256,
    storage_root: [32]u8,
    code_hash: [32]u8,
) ![]u8 {
    // [nonce, balance, storageRoot, codeHash]; see account_payload_min/max for why the
    // list header is always the one-length-byte form.
    const payload = uintRlpLen(nonce) + uintRlpLen(balance) + 2 * hash_rlp_len;
    const out = try alloc.alloc(u8, account_header_len + payload);
    out[0] = list_long_1;
    out[1] = @intCast(payload);
    var pos: usize = account_header_len;
    pos += writeUintRlp(out[pos..], nonce);
    pos += writeUintRlp(out[pos..], balance);
    out[pos] = hash_prefix;
    @memcpy(out[pos + 1 ..][0..32], &storage_root);
    out[pos + hash_rlp_len] = hash_prefix;
    @memcpy(out[pos + hash_rlp_len + 1 ..][0..32], &code_hash);
    return out;
}

/// Length of the RLP encoding of an integer, as rlp.encodeU256 writes it.
pub fn uintRlpLen(n: u256) usize {
    if (n < 0x80) return 1;
    return 1 + (256 - @as(usize, @clz(n)) + 7) / 8;
}

/// Writes the RLP encoding of an integer (minimal big-endian bytes as a byte string, 0x80
/// for zero) to the start of `out` and returns its length, as rlp.encodeU256 would.
fn writeUintRlp(out: []u8, n: u256) usize {
    if (n == 0) {
        out[0] = 0x80;
        return 1;
    }
    if (n < 0x80) {
        out[0] = @intCast(n);
        return 1;
    }
    const len = (256 - @as(usize, @clz(n)) + 7) / 8;
    var buf: [32]u8 = undefined;
    primitives.writeBe(u256, &buf, n);
    out[0] = @intCast(0x80 + len);
    @memcpy(out[1..][0..len], buf[32 - len ..]);
    return 1 + len;
}

/// Typed receipt RLP (`type ++ rlp(body)` for typed, `rlp(body)` for legacy), sized up
/// front and written in one pass, as the generic rlp helpers would encode it.
pub fn encodeReceiptRlp(alloc: std.mem.Allocator, receipt: types.Receipt) ![]u8 {
    var logs_payload: usize = 0;
    for (receipt.logs) |log| logs_payload += rlp.listLen(logPayloadLen(log));
    // Pre-Byzantium (EIP-658): first field is the 32-byte stateRoot. Post-Byzantium: the
    // status byte, 0x01 for success and the empty string for failure; both are 1 byte.
    const first_len: usize = if (receipt.state_root != null) hash_rlp_len else 1;
    const payload = first_len + rlp.uintLen(u64, receipt.cumulative_gas_used) +
        rlp.strLen(&receipt.logs_bloom) + rlp.listLen(logs_payload);
    const type_len: usize = @intFromBool(receipt.type != 0);
    const out = try alloc.alloc(u8, type_len + rlp.listLen(payload));
    errdefer alloc.free(out);

    var w = rlp.Writer{ .buf = out };
    if (type_len != 0) w.byte(receipt.type);
    w.listHeader(payload);
    if (receipt.state_root) |sr| {
        w.str(&sr);
    } else {
        w.str(if (receipt.status == 1) &.{0x01} else &.{});
    }
    w.uint(u64, receipt.cumulative_gas_used);
    w.str(&receipt.logs_bloom);
    w.listHeader(logs_payload);
    for (receipt.logs) |log| {
        // [address, [topic, ...], data]
        w.listHeader(logPayloadLen(log));
        w.str(&log.address);
        w.listHeader(log.topics.len * hash_rlp_len);
        for (log.topics) |*t| w.str(t);
        w.str(log.data);
    }
    // Not an assert: release builds are ReleaseFast, where a sizing/write mismatch would
    // otherwise leave part of the receipt uninitialised.
    if (w.pos != out.len) return error.ReceiptSizeMismatch;
    return out;
}

fn logPayloadLen(log: types.Log) usize {
    return rlp.strLen(&log.address) + rlp.listLen(log.topics.len * hash_rlp_len) + rlp.strLen(log.data);
}

/// RLP-encode a transaction index as the trie key.
fn rlpIndex(alloc: std.mem.Allocator, i: usize) ![]u8 {
    return rlp.encodeU64(alloc, i);
}

/// Encode a signed transaction to its wire bytes (type_byte ++ rlp for typed).
/// Types 0-2 only; computeTxRoot substitutes empty bytes on error.
fn encodeTxBytes(
    alloc: std.mem.Allocator,
    tx: *const types.TxInput,
    chain_id: u64,
    v_override: ?u256,
    r_override: ?u256,
    s_override: ?u256,
) ![]u8 {
    const v = v_override orelse tx.v orelse 0;
    const r = r_override orelse tx.r orelse 0;
    const s = s_override orelse tx.s orelse 0;

    // Encode access list
    var al_items = std.ArrayListUnmanaged([]const u8).empty;
    for (tx.access_list) |entry| {
        var key_items = std.ArrayListUnmanaged([]const u8).empty;
        for (entry.storage_keys) |key| try key_items.append(alloc, try rlp.encodeBytes(alloc, &key));
        const al_entry_parts = [_][]const u8{
            try rlp.encodeBytes(alloc, &entry.address),
            try rlp.encodeList(alloc, key_items.items),
        };
        try al_items.append(alloc, try rlp.encodeList(alloc, &al_entry_parts));
    }
    const al_enc = try rlp.encodeList(alloc, al_items.items);
    const to_enc = if (tx.to) |to| try rlp.encodeBytes(alloc, &to) else try rlp.encodeBytes(alloc, &.{});

    return switch (tx.type) {
        0 => blk: {
            const items = [_][]const u8{
                try rlp.encodeU64(alloc, tx.nonce orelse 0),
                try rlp.encodeU128(alloc, tx.gas_price orelse 0),
                try rlp.encodeU64(alloc, tx.gas),
                to_enc,
                try rlp.encodeU256(alloc, tx.value),
                try rlp.encodeBytes(alloc, tx.data),
                try rlp.encodeU256(alloc, v),
                try rlp.encodeU256(alloc, r),
                try rlp.encodeU256(alloc, s),
            };
            break :blk try rlp.encodeList(alloc, &items);
        },
        1 => blk: {
            const items = [_][]const u8{
                try rlp.encodeU64(alloc, tx.chain_id orelse chain_id),
                try rlp.encodeU64(alloc, tx.nonce orelse 0),
                try rlp.encodeU128(alloc, tx.gas_price orelse 0),
                try rlp.encodeU64(alloc, tx.gas),
                to_enc,
                try rlp.encodeU256(alloc, tx.value),
                try rlp.encodeBytes(alloc, tx.data),
                al_enc,
                try rlp.encodeU256(alloc, v),
                try rlp.encodeU256(alloc, r),
                try rlp.encodeU256(alloc, s),
            };
            break :blk try rlp.concat(alloc, &.{ &.{0x01}, try rlp.encodeList(alloc, &items) });
        },
        2 => blk: {
            const items = [_][]const u8{
                try rlp.encodeU64(alloc, tx.chain_id orelse chain_id),
                try rlp.encodeU64(alloc, tx.nonce orelse 0),
                try rlp.encodeU128(alloc, tx.max_priority_fee_per_gas orelse 0),
                try rlp.encodeU128(alloc, tx.max_fee_per_gas orelse 0),
                try rlp.encodeU64(alloc, tx.gas),
                to_enc,
                try rlp.encodeU256(alloc, tx.value),
                try rlp.encodeBytes(alloc, tx.data),
                al_enc,
                try rlp.encodeU256(alloc, v),
                try rlp.encodeU256(alloc, r),
                try rlp.encodeU256(alloc, s),
            };
            break :blk try rlp.concat(alloc, &.{ &.{0x02}, try rlp.encodeList(alloc, &items) });
        },
        else => return error.UnsupportedTxType,
    };
}

const KECCAK_EMPTY: [32]u8 = [_]u8{
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c,
    0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b,
    0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
};
