//! Block-level transition tests: a witness that cannot serve a read must mark the
//! block invalid, plus per-chain system-contract and deposit-contract addresses.

const std = @import("std");
const primitives = @import("primitives");
const state_mod = @import("state");
const bytecode_mod = @import("bytecode");
const context_mod = @import("context");
const input = @import("executor_types");

const database_mod = @import("database");
const SystemContracts = @import("input").SystemContracts;

const mpt = @import("mpt");
const db_mod = @import("db");

const transition_mod = @import("./transition.zig");
const output_mod = @import("./output.zig");
const transitionWithContext = transition_mod.transitionWithContext;
const TransitionResult = transition_mod.TransitionResult;

const TEST_SENDER: input.Address = @splat(0x11);
const TEST_COINBASE: input.Address = @splat(0x22);
const TEST_RECIPIENT: input.Address = @splat(0x33);

// A database that resolves only the accounts a block legitimately needs and fails
// for anything else, standing in for a stateless witness that is missing the
// CREATE target account. Mirrors WitnessDatabase's duck-typed surface.
const PartialWitnessDb = struct {
    fn known(address: input.Address) bool {
        return std.mem.eql(u8, &address, &TEST_SENDER) or
            std.mem.eql(u8, &address, &TEST_COINBASE) or
            std.mem.eql(u8, &address, &TEST_RECIPIENT);
    }

    pub fn basic(_: *@This(), address: input.Address) !?state_mod.AccountInfo {
        if (!known(address)) return error.InvalidWitness;
        var info = state_mod.AccountInfo.default();
        info.balance = 1_000_000_000_000;
        return info;
    }

    pub fn codeByHash(_: *@This(), _: primitives.Hash) !bytecode_mod.Bytecode {
        return bytecode_mod.Bytecode.newLegacy(&.{});
    }

    pub fn storage(_: *@This(), _: primitives.Address, _: primitives.StorageKey) !primitives.StorageValue {
        return 0;
    }

    pub fn blockHash(_: *@This(), _: u64) !primitives.Hash {
        return @splat(0);
    }
};

fn testEnv() input.Env {
    return .{ .coinbase = TEST_COINBASE, .gas_limit = 30_000_000, .base_fee = 0 };
}

fn makeTestCtx() context_mod.Context(PartialWitnessDb) {
    return context_mod.Context(PartialWitnessDb).new(.{}, primitives.SpecId.shanghai);
}

fn runTestBlock(arena: std.mem.Allocator, ctx: anytype, txs: []input.TxInput) !TransitionResult {
    // As executeBlockStateless does: the fee goes to the block's beneficiary.
    ctx.block = transition_mod.buildBlockEnv(testEnv(), primitives.SpecId.shanghai);
    const pre_alloc: std.AutoHashMapUnmanaged(input.Address, input.AllocAccount) = .{};
    return transitionWithContext(
        arena,
        ctx,
        pre_alloc,
        testEnv(),
        txs,
        primitives.SpecId.shanghai,
        1,
        SystemContracts.forChainId(1),
        0,
    );
}

// Integration counterpart to the unit tests in db/tests.zig and host_tests.zig:
// those prove the database error is raised and that setupCreate marks ctx_error,
// this proves it survives a whole block execution -- the block is rejected
// rather than completing as if the CREATE legitimately failed.
test "a CREATE whose target is absent from the witness marks the block invalid" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    // to == null makes this a CREATE. The target address is derived from the
    // sender and nonce, so it is not one of the addresses the stub DB can resolve.
    var txs = [_]input.TxInput{.{
        .from = TEST_SENDER,
        .to = null,
        .nonce = 0,
        .gas = 200_000,
        .gas_price = 1,
        .data = &[_]u8{ 0x60, 0x00, 0x60, 0x00, 0xf3 }, // RETURN empty
    }};

    var ctx = makeTestCtx();
    // Whether this returns a value or an error is not the contract; the mark is.
    _ = runTestBlock(arena_state.allocator(), &ctx, &txs) catch {};

    try std.testing.expectEqual(
        context_mod.ContextError.database_error,
        ctx.ctx_error,
    );
}

// Control: the same stub DB and block shape, but a plain transfer to an address
// the witness *can* prove. Without this, the test above would also pass if every
// block were marked invalid for an unrelated reason.
test "a block whose accounts are all provable is not marked invalid" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var txs = [_]input.TxInput{.{
        .from = TEST_SENDER,
        .to = TEST_RECIPIENT,
        .nonce = 0,
        .gas = 100_000,
        .gas_price = 1,
        .value = 1,
    }};

    var ctx = makeTestCtx();
    _ = try runTestBlock(arena_state.allocator(), &ctx, &txs);

    try std.testing.expectEqual(context_mod.ContextError.ok, ctx.ctx_error);
}

// The stub DB cannot prove the system contracts, so the pre- and post-block system
// calls (EIP-2935, EIP-7002, EIP-7251) find their target unprovable.
test "a system contract absent from the witness marks the block invalid" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var env = testEnv();
    env.parent_hash = @splat(0x44);
    var ctx = context_mod.Context(PartialWitnessDb).new(.{}, primitives.SpecId.prague);
    const pre_alloc: std.AutoHashMapUnmanaged(input.Address, input.AllocAccount) = .{};
    _ = transitionWithContext(arena_state.allocator(), &ctx, pre_alloc, env, &.{}, primitives.SpecId.prague, 1, SystemContracts.forChainId(1), 0) catch {};

    try std.testing.expectEqual(context_mod.ContextError.database_error, ctx.ctx_error);
}

// A witness that proves every account (any other address as absent) and the
// recipient's delegation designator, but not the code of the delegate it points to
// unless `delegate_code_known`.
const DelegationWitnessDb = struct {
    delegate_code_known: bool,

    const DELEGATE: input.Address = @splat(0x55);
    const DESIGNATOR_HASH: primitives.Hash = @splat(0xd1);
    const DELEGATE_CODE_HASH: primitives.Hash = @splat(0xd2);

    pub fn basic(_: *@This(), address: input.Address) !?state_mod.AccountInfo {
        var info = state_mod.AccountInfo.default();
        if (std.mem.eql(u8, &address, &TEST_SENDER) or std.mem.eql(u8, &address, &TEST_COINBASE)) {
            info.balance = 1_000_000_000_000;
        } else if (std.mem.eql(u8, &address, &TEST_RECIPIENT)) {
            info.code_hash = DESIGNATOR_HASH;
            info.code = null; // loaded through codeByHash, as WitnessDatabase does
        } else if (std.mem.eql(u8, &address, &DELEGATE)) {
            info.code_hash = DELEGATE_CODE_HASH;
            info.code = null;
        } else return null;
        return info;
    }

    pub fn codeByHash(self: *@This(), code_hash: primitives.Hash) !bytecode_mod.Bytecode {
        if (std.mem.eql(u8, &code_hash, &DESIGNATOR_HASH)) {
            return .{ .eip7702 = bytecode_mod.Eip7702Bytecode.new(DELEGATE) };
        }
        if (std.mem.eql(u8, &code_hash, &DELEGATE_CODE_HASH) and self.delegate_code_known) {
            return bytecode_mod.Bytecode.newLegacy(&.{0x00}); // STOP
        }
        return error.InvalidWitness;
    }

    pub fn storage(_: *@This(), _: primitives.Address, _: primitives.StorageKey) !primitives.StorageValue {
        return 0;
    }

    pub fn blockHash(_: *@This(), _: u64) !primitives.Hash {
        return @splat(0);
    }
};

fn runDelegatedCall(delegate_code_known: bool) !context_mod.ContextError {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var txs = [_]input.TxInput{.{
        .from = TEST_SENDER,
        .to = TEST_RECIPIENT,
        .nonce = 0,
        .gas = 100_000,
        .gas_price = 1,
    }};
    var ctx = context_mod.Context(DelegationWitnessDb).new(.{ .delegate_code_known = delegate_code_known }, primitives.SpecId.prague);
    const pre_alloc: std.AutoHashMapUnmanaged(input.Address, input.AllocAccount) = .{};
    _ = transitionWithContext(arena_state.allocator(), &ctx, pre_alloc, testEnv(), &txs, primitives.SpecId.prague, 1, SystemContracts.forChainId(1), 0) catch {};
    return ctx.ctx_error;
}

// A STOP delegate run as empty code gives the same result, so only the witness
// check can reject the block.
test "a transaction to a delegated account whose delegate code is absent from the witness marks the block invalid" {
    try std.testing.expectEqual(context_mod.ContextError.database_error, try runDelegatedCall(false));
}

test "a transaction to a delegated account whose delegate code is in the witness is not marked invalid" {
    try std.testing.expectEqual(context_mod.ContextError.ok, try runDelegatedCall(true));
}

fn depositReceipt(log: *input.Log) input.Receipt {
    return .{
        .type = 2,
        .tx_index = 0,
        .block_hash = @splat(0),
        .block_number = 0,
        .from = TEST_SENDER,
        .to = log.address,
        .cumulative_gas_used = 0,
        .gas_used = 0,
        .contract_address = null,
        .logs = @as(*[1]input.Log, log),
        .logs_bloom = @splat(0),
        .status = 1,
        .effective_gas_price = 0,
    };
}

test "deposit requests come from the chain's own deposit contract" {
    const sepolia: u64 = 11155111;
    var topics = [_]input.Hash{transition_mod.DEPOSIT_EVENT_TOPIC};
    var data: [576]u8 = @splat(0);
    data[192] = 0xaa; // first pubkey byte
    var log = input.Log{
        .address = SystemContracts.forChainId(sepolia).deposit,
        .topics = &topics,
        .data = &data,
        .block_number = 0,
        .tx_index = 0,
        .block_hash = @splat(0),
        .log_index = 0,
    };
    const receipts = [_]input.Receipt{depositReceipt(&log)};

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const on_sepolia = try transition_mod.collectDeposits(a, &receipts, SystemContracts.forChainId(sepolia).deposit);
    try std.testing.expectEqual(@as(usize, 192), on_sepolia.len);
    try std.testing.expectEqual(@as(u8, 0xaa), on_sepolia[0]);

    // The same log on mainnet comes from a contract other than mainnet's, so it is no deposit.
    const on_mainnet = try transition_mod.collectDeposits(a, &receipts, SystemContracts.forChainId(1).deposit);
    try std.testing.expectEqual(@as(usize, 0), on_mainnet.len);
}

test "a configured deposit contract replaces the chain-id default" {
    const custom: input.Address = @splat(0x3a);
    var topics = [_]input.Hash{transition_mod.DEPOSIT_EVENT_TOPIC};
    var data: [576]u8 = @splat(0);
    var log = input.Log{
        .address = custom,
        .topics = &topics,
        .data = &data,
        .block_number = 0,
        .tx_index = 0,
        .block_hash = @splat(0),
        .log_index = 0,
    };
    const receipts = [_]input.Receipt{depositReceipt(&log)};

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const contracts: SystemContracts = .{ .deposit = custom };
    try std.testing.expectEqual(@as(usize, 192), (try transition_mod.collectDeposits(a, &receipts, contracts.deposit)).len);
    try std.testing.expectEqual(@as(usize, 0), (try transition_mod.collectDeposits(a, &receipts, SystemContracts.forChainId(1).deposit)).len);
}

/// Runs an empty block under `spec` over a pre-state holding a single contract at
/// `deployed_at` whose code returns `ret_len` zero bytes, with the given system-contract
/// addresses.
fn runBlockWithRequestContract(arena: std.mem.Allocator, spec: primitives.SpecId, deployed_at: input.Address, ret_len: u8, contracts: SystemContracts) !TransitionResult {
    // PUSH1 ret_len, PUSH1 0, RETURN
    const code = [_]u8{ 0x60, ret_len, 0x60, 0x00, 0xf3 };
    var db = database_mod.InMemoryDB.init(std.testing.allocator);
    const bc = bytecode_mod.Bytecode.newLegacy(&code);
    const code_hash = bc.hashSlow();
    try db.insertCode(code_hash, bc);
    try db.insertAccount(deployed_at, .{ .balance = 0, .nonce = 1, .code_hash = code_hash, .code = null });

    var ctx = context_mod.Context(database_mod.InMemoryDB).new(db, spec);
    defer ctx.journaled_state.database.deinit();
    defer ctx.journaled_state.deinit();
    const env = testEnv();
    ctx.block = transition_mod.buildBlockEnv(env, spec);
    ctx.cfg.chain_id = 1;

    var pre_alloc: std.AutoHashMapUnmanaged(input.Address, input.AllocAccount) = .{};
    try pre_alloc.put(arena, deployed_at, .{ .nonce = 1, .code = &code });
    return transitionWithContext(arena, &ctx, pre_alloc, env, &.{}, spec, 1, contracts, 0);
}

test "withdrawal requests are read from the configured EIP-7002 contract" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const custom: input.Address = @splat(0x9a);
    const one_request: [76]u8 = @splat(0);
    const expected = try transition_mod.computeRequestsHash(a, &.{}, &one_request, &.{}, &.{}, &.{});
    const no_requests = try transition_mod.computeRequestsHash(a, &.{}, &.{}, &.{}, &.{}, &.{});

    // Configured to the address the contract lives at: its output is a withdrawal request.
    const configured = try runBlockWithRequestContract(a, .prague, custom, 76, .{ .withdrawal_request = custom });
    try std.testing.expectEqualSlices(u8, &expected, &configured.requests_hash);

    // Mainnet defaults: the call targets the canonical address, which holds no code here,
    // so the block yields no requests.
    const defaults = try runBlockWithRequestContract(a, .prague, custom, 76, .{});
    try std.testing.expectEqualSlices(u8, &no_requests, &defaults.requests_hash);
}

test "builder exit requests are read from the configured EIP-8282 contract" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const custom: input.Address = @splat(0x82);
    const one_exit: [68]u8 = @splat(0);
    const expected = try transition_mod.computeRequestsHash(a, &.{}, &.{}, &.{}, &.{}, &one_exit);
    const no_requests = try transition_mod.computeRequestsHash(a, &.{}, &.{}, &.{}, &.{}, &.{});

    const configured = try runBlockWithRequestContract(a, .amsterdam, custom, 68, .{ .builder_exit_request = custom });
    try std.testing.expectEqualSlices(u8, &expected, &configured.requests_hash);

    const defaults = try runBlockWithRequestContract(a, .amsterdam, custom, 68, .{});
    try std.testing.expectEqualSlices(u8, &no_requests, &defaults.requests_hash);
}

// A witness that proves the accounts but not the recipient's code, which the top-level
// call loads before it executes.
const UnprovableCodeDb = struct {
    const CODE_HASH: primitives.Hash = @splat(0xc0);

    pub fn basic(_: *@This(), address: input.Address) !?state_mod.AccountInfo {
        var info = state_mod.AccountInfo.default();
        if (std.mem.eql(u8, &address, &TEST_SENDER) or std.mem.eql(u8, &address, &TEST_COINBASE)) {
            info.balance = 1_000_000_000_000;
        } else if (std.mem.eql(u8, &address, &TEST_RECIPIENT)) {
            info.code_hash = CODE_HASH;
            info.code = null; // loaded through codeByHash, as WitnessDatabase does
        } else return null;
        return info;
    }

    pub fn codeByHash(_: *@This(), _: primitives.Hash) !bytecode_mod.Bytecode {
        return error.InvalidWitness;
    }

    pub fn storage(_: *@This(), _: primitives.Address, _: primitives.StorageKey) !primitives.StorageValue {
        return 0;
    }

    pub fn blockHash(_: *@This(), _: u64) !primitives.Hash {
        return @splat(0);
    }
};

test "a transaction whose recipient code is absent from the witness marks the block invalid" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var txs = [_]input.TxInput{.{
        .from = TEST_SENDER,
        .to = TEST_RECIPIENT,
        .nonce = 0,
        .gas = 100_000,
        .gas_price = 1,
    }};
    var ctx = context_mod.Context(UnprovableCodeDb).new(.{}, primitives.SpecId.shanghai);
    _ = runTestBlock(arena_state.allocator(), &ctx, &txs) catch {};

    try std.testing.expectEqual(context_mod.ContextError.database_error, ctx.ctx_error);
}

// A witness that proves the EIP-7002 request contract, whose code reads storage slot 0,
// but proves that slot only if `slot_known`. Every other account is absent.
const RequestQueueDb = struct {
    slot_known: bool,

    const EIP7002_ADDRESS: input.Address = .{
        0x00, 0x00, 0x09, 0x61, 0xef, 0x48, 0x0e, 0xb5, 0x5e, 0x80,
        0xd1, 0x9a, 0xd8, 0x35, 0x79, 0xa6, 0x4c, 0x00, 0x70, 0x02,
    };
    const CODE_HASH: primitives.Hash = @splat(0xc1);

    pub fn basic(_: *@This(), address: input.Address) !?state_mod.AccountInfo {
        if (!std.mem.eql(u8, &address, &EIP7002_ADDRESS)) return null;
        var info = state_mod.AccountInfo.default();
        info.code_hash = CODE_HASH;
        info.code = null; // loaded through codeByHash, as WitnessDatabase does
        return info;
    }

    pub fn codeByHash(_: *@This(), _: primitives.Hash) !bytecode_mod.Bytecode {
        return bytecode_mod.Bytecode.newLegacy(&.{ 0x60, 0x00, 0x54, 0x00 }); // PUSH1 0 SLOAD STOP
    }

    pub fn storage(self: *@This(), _: primitives.Address, _: primitives.StorageKey) !primitives.StorageValue {
        if (!self.slot_known) return error.InvalidWitness;
        return 0;
    }

    pub fn blockHash(_: *@This(), _: u64) !primitives.Hash {
        return @splat(0);
    }
};

fn runEmptyPragueBlock(db: RequestQueueDb) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var ctx = context_mod.Context(RequestQueueDb).new(db, primitives.SpecId.prague);
    ctx.block = transition_mod.buildBlockEnv(testEnv(), primitives.SpecId.prague);
    const pre_alloc: std.AutoHashMapUnmanaged(input.Address, input.AllocAccount) = .{};
    _ = try transitionWithContext(arena_state.allocator(), &ctx, pre_alloc, testEnv(), &.{}, primitives.SpecId.prague, 1, SystemContracts.forChainId(1), 0);
}

test "a post-block system call that reads unprovable storage fails as an incomplete witness" {
    try std.testing.expectError(error.InvalidWitness, runEmptyPragueBlock(.{ .slot_known = false }));
}

test "a post-block system call whose reads are provable succeeds" {
    try runEmptyPragueBlock(.{ .slot_known = true });
}

// A witness holding an empty account (impossible after EIP-7523, but a witness can
// carry one) and a recipient whose code reads that account's balance and writes a slot:
// BALANCE(EMPTY) POP, SSTORE(1, 7), STOP.
const EmptyAccountDb = struct {
    const EMPTY: input.Address = @splat(0x44);
    const CODE = [_]u8{0x73} ++ EMPTY ++ [_]u8{ 0x31, 0x50, 0x60, 0x07, 0x60, 0x01, 0x55, 0x00 };

    pub fn basic(_: *@This(), address: input.Address) !?state_mod.AccountInfo {
        var info = state_mod.AccountInfo.default();
        if (std.mem.eql(u8, &address, &TEST_SENDER) or std.mem.eql(u8, &address, &TEST_COINBASE)) {
            info.balance = 1_000_000_000_000;
        } else if (std.mem.eql(u8, &address, &TEST_RECIPIENT)) {
            std.crypto.hash.sha3.Keccak256.hash(&CODE, &info.code_hash, .{});
            info.code = bytecode_mod.Bytecode.newLegacy(&CODE);
        } else if (!std.mem.eql(u8, &address, &EMPTY)) return null;
        return info;
    }

    pub fn codeByHash(_: *@This(), _: primitives.Hash) !bytecode_mod.Bytecode {
        return bytecode_mod.Bytecode.newLegacy(&CODE);
    }

    pub fn storage(_: *@This(), _: primitives.Address, _: primitives.StorageKey) !primitives.StorageValue {
        return 0;
    }

    pub fn blockHash(_: *@This(), _: u64) !primitives.Hash {
        return @splat(0);
    }
};

// Pre-state as computeStateRootFromJournal sees it: the empty account's proven leaf when
// the trie holds one, nothing else (so every other account is written, storage from scratch).
const EmptyAccountOriginals = struct {
    in_trie: bool,

    pub fn originalAccount(self: @This(), address: input.Address) ?db_mod.WitnessDatabase.OriginalAccount {
        if (!self.in_trie or !std.mem.eql(u8, &address, &EmptyAccountDb.EMPTY)) return null;
        return .{ .storage_root = mpt.builder.EMPTY_TRIE_HASH, .exists = true };
    }
};

const JournalRootCase = struct {
    /// State root computed from the journal over the pre-state trie.
    from_journal: primitives.Hash,
    /// The same block's post-state as extractPostState gives it, built from scratch.
    extracted: primitives.Hash,
    /// As `extracted`, with the empty account's leaf added.
    extracted_with_empty: primitives.Hash,
};

/// Runs one transaction to the recipient, plus `withdrawals`, over a pre-state trie that is
/// empty or holds only the empty account's leaf.
fn journalRootCase(empty_in_trie: bool, withdrawals: []const input.Withdrawal) !JournalRootCase {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var txs = [_]input.TxInput{.{ .from = TEST_SENDER, .to = TEST_RECIPIENT, .nonce = 0, .gas = 100_000, .gas_price = 1 }};
    var env = testEnv();
    env.withdrawals = @constCast(withdrawals);
    var ctx = context_mod.Context(EmptyAccountDb).new(.{}, primitives.SpecId.shanghai);
    defer ctx.journaled_state.deinit();
    ctx.block = transition_mod.buildBlockEnv(env, primitives.SpecId.shanghai);
    var result = try transitionWithContext(arena, &ctx, .{}, env, &txs, primitives.SpecId.shanghai, 1, SystemContracts.forChainId(1), 0);
    try std.testing.expectEqual(context_mod.ContextError.ok, ctx.ctx_error);

    // The empty account's leaf, alone in a trie: [hex-prefix(key), [0, 0, EMPTY_TRIE_HASH, KECCAK_EMPTY]].
    const leaf = [_]u8{ 0xf8, 0x6a, 0xa1, 0x20 } ++ mpt.keccak256(&EmptyAccountDb.EMPTY) ++
        [_]u8{ 0xb8, 0x46, 0xf8, 0x44, 0x80, 0x80, 0xa0 } ++ mpt.builder.EMPTY_TRIE_HASH ++ [_]u8{0xa0} ++ primitives.KECCAK_EMPTY;
    var index = mpt.NodeIndex.init(arena);
    var pre_root: primitives.Hash = mpt.builder.EMPTY_TRIE_HASH;
    if (empty_in_trie) {
        pre_root = mpt.keccak256(&leaf);
        try index.put(pre_root, &leaf);
    }

    const from_journal = try output_mod.computeStateRootFromJournal(
        arena,
        pre_root,
        &ctx.journaled_state.inner.evm_state,
        primitives.SpecId.shanghai,
        &index,
        EmptyAccountOriginals{ .in_trie = empty_in_trie },
    );
    const extracted = try output_mod.computeStateRoot(arena, result.alloc, &.{});
    try std.testing.expect(!result.alloc.contains(EmptyAccountDb.EMPTY));
    try result.alloc.put(arena, EmptyAccountDb.EMPTY, .{});
    const extracted_with_empty = try output_mod.computeStateRoot(arena, result.alloc, &.{});
    if (empty_in_trie) {
        var only_empty: std.AutoHashMapUnmanaged(input.Address, input.AllocAccount) = .empty;
        try only_empty.put(arena, EmptyAccountDb.EMPTY, .{});
        try std.testing.expectEqual(pre_root, try output_mod.computeStateRoot(arena, only_empty, &.{}));
    }
    return .{ .from_journal = from_journal, .extracted = extracted, .extracted_with_empty = extracted_with_empty };
}

test "state root from the journal matches the extracted post-state built from scratch" {
    const c = try journalRootCase(false, &.{});
    try std.testing.expectEqual(c.extracted, c.from_journal);
}

test "an empty account the block only reads keeps its leaf" {
    const c = try journalRootCase(true, &.{});
    try std.testing.expectEqual(c.extracted_with_empty, c.from_journal);
}

test "an empty account touched by a zero-amount withdrawal is deleted" {
    const wd = [_]input.Withdrawal{.{ .index = 0, .validator_index = 0, .address = EmptyAccountDb.EMPTY, .amount = 0 }};
    const c = try journalRootCase(true, &wd);
    try std.testing.expectEqual(c.extracted, c.from_journal);
}
