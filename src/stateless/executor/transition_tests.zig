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

const transition_mod = @import("./transition.zig");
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

// A witness holding only the funded sender: every other address is proven absent.
const FundedSenderDb = struct {
    pub fn basic(_: *@This(), address: input.Address) !?state_mod.AccountInfo {
        if (!std.mem.eql(u8, &address, &TEST_SENDER)) return null;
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

fn runHomesteadCreate(arena: std.mem.Allocator, ctx: *context_mod.Context(FundedSenderDb)) !TransitionResult {
    const env: input.Env = .{ .coinbase = TEST_COINBASE, .gas_limit = 30_000_000 };
    var txs = [_]input.TxInput{.{
        .from = TEST_SENDER,
        .to = null,
        .nonce = 0,
        .gas = 200_000,
        .gas_price = 1,
        .data = &[_]u8{ 0x60, 0x00, 0x60, 0x00, 0xf3 }, // RETURN empty
    }};
    ctx.block = transition_mod.buildBlockEnv(env, primitives.SpecId.homestead);
    return transitionWithContext(arena, ctx, .{}, env, &txs, primitives.SpecId.homestead, 1, null, 0);
}

// Fails only the allocation at `fail_index`; the ones after it succeed, as when one large
// request overruns a bump heap that still fits smaller ones. A swallowed failure then lets
// the block complete instead of failing it.
const FailOnceAllocator = struct {
    backing: std.mem.Allocator,
    fail_index: usize,
    index: usize = 0,
    failed: bool = false,

    fn allocator(self: *FailOnceAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = std.mem.Allocator.noResize,
            .remap = std.mem.Allocator.noRemap,
            .free = std.mem.Allocator.noFree,
        } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *FailOnceAllocator = @ptrCast(@alignCast(ctx));
        defer self.index += 1;
        if (self.index == self.fail_index) {
            self.failed = true;
            return null;
        }
        return self.backing.rawAlloc(len, alignment, ret_addr);
    }
};

test "a block fails with OutOfMemory at every allocation that runs out" {
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        var failing: FailOnceAllocator = .{ .backing = arena_state.allocator(), .fail_index = fail_index };
        var ctx = context_mod.Context(FundedSenderDb).new(.{}, primitives.SpecId.homestead);

        const result = runHomesteadCreate(failing.allocator(), &ctx);
        if (failing.failed) {
            try std.testing.expectError(error.OutOfMemory, result);
            continue;
        }
        // Pre-Byzantium receipts carry the created address and the intermediate state root.
        const receipt = (try result).receipts[0];
        try std.testing.expect(receipt.contract_address != null);
        try std.testing.expect(receipt.state_root != null);
        break;
    }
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

/// Runs an empty block under `spec` over a pre-state holding a contract at `deployed_at`
/// whose code returns `ret_len` zero bytes, and a contract that returns nothing at each of
/// `others`, with the given system-contract addresses.
fn runBlockWithRequestContract(arena: std.mem.Allocator, spec: primitives.SpecId, deployed_at: input.Address, ret_len: u8, contracts: SystemContracts, others: []const input.Address) !TransitionResult {
    // PUSH1 ret_len, PUSH1 0, RETURN
    const code = [_]u8{ 0x60, ret_len, 0x60, 0x00, 0xf3 };
    var db = database_mod.InMemoryDB.init(std.testing.allocator);
    const bc = bytecode_mod.Bytecode.newLegacy(&code);
    const code_hash = bc.hashSlow();
    try db.insertCode(code_hash, bc);
    try db.insertAccount(deployed_at, .{ .balance = 0, .nonce = 1, .code_hash = code_hash, .code = null });
    const stop = [_]u8{0x00};
    const stop_bc = bytecode_mod.Bytecode.newLegacy(&stop);
    const stop_hash = stop_bc.hashSlow();
    try db.insertCode(stop_hash, stop_bc);
    for (others) |addr| try db.insertAccount(addr, .{ .balance = 0, .nonce = 1, .code_hash = stop_hash, .code = null });

    var ctx = context_mod.Context(database_mod.InMemoryDB).new(db, spec);
    defer ctx.journaled_state.database.deinit();
    defer ctx.journaled_state.deinit();
    const env = testEnv();
    ctx.block = transition_mod.buildBlockEnv(env, spec);
    ctx.cfg.chain_id = 1;

    var pre_alloc: std.AutoHashMapUnmanaged(input.Address, input.AllocAccount) = .{};
    try pre_alloc.put(arena, deployed_at, .{ .nonce = 1, .code = &code });
    for (others) |addr| try pre_alloc.put(arena, addr, .{ .nonce = 1, .code = &stop });
    return transitionWithContext(arena, &ctx, pre_alloc, env, &.{}, spec, 1, contracts, 0);
}

test "withdrawal requests are read from the configured EIP-7002 contract" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const custom: input.Address = @splat(0x9a);
    const one_request: [76]u8 = @splat(0);
    const expected = try transition_mod.computeRequestsHash(a, &.{}, &one_request, &.{}, &.{}, &.{});
    const others = [_]input.Address{SystemContracts.MAINNET_CONSOLIDATION_REQUEST};

    // Configured to the address the contract lives at: its output is a withdrawal request.
    const configured = try runBlockWithRequestContract(a, .prague, custom, 76, .{ .withdrawal_request = custom }, &others);
    try std.testing.expectEqualSlices(u8, &expected, &configured.requests_hash);

    // Mainnet defaults: the call targets the canonical address, which holds no code here,
    // so the block is invalid.
    try std.testing.expectError(error.SystemContractEmpty, runBlockWithRequestContract(a, .prague, custom, 76, .{}, &others));
}

test "a post-block system contract without code invalidates the block" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    // The EIP-7002 contract is deployed, the EIP-7251 one is not.
    try std.testing.expectError(
        error.SystemContractEmpty,
        runBlockWithRequestContract(arena.allocator(), .prague, SystemContracts.MAINNET_WITHDRAWAL_REQUEST, 0, .{}, &.{}),
    );
    try std.testing.expectEqualStrings(
        "BlockException.SYSTEM_CONTRACT_EMPTY",
        @import("./exceptions.zig").mapBlockError(error.SystemContractEmpty).?,
    );
}

test "builder exit requests are read from the configured EIP-8282 contract" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const custom: input.Address = @splat(0x82);
    const one_exit: [68]u8 = @splat(0);
    const expected = try transition_mod.computeRequestsHash(a, &.{}, &.{}, &.{}, &.{}, &one_exit);
    const others = [_]input.Address{
        SystemContracts.MAINNET_WITHDRAWAL_REQUEST,
        SystemContracts.MAINNET_CONSOLIDATION_REQUEST,
        SystemContracts.MAINNET_BUILDER_DEPOSIT_REQUEST,
    };

    const configured = try runBlockWithRequestContract(a, .amsterdam, custom, 68, .{ .builder_exit_request = custom }, &others);
    try std.testing.expectEqualSlices(u8, &expected, &configured.requests_hash);

    try std.testing.expectError(error.SystemContractEmpty, runBlockWithRequestContract(a, .amsterdam, custom, 68, .{}, &others));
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

// A witness that proves the EIP-7002 and EIP-7251 request contracts, whose code reads
// storage slot 0, but proves that slot only if `slot_known`. Every other account is absent.
const RequestQueueDb = struct {
    slot_known: bool,

    const CODE_HASH: primitives.Hash = @splat(0xc1);

    pub fn basic(_: *@This(), address: input.Address) !?state_mod.AccountInfo {
        if (!std.mem.eql(u8, &address, &SystemContracts.MAINNET_WITHDRAWAL_REQUEST) and
            !std.mem.eql(u8, &address, &SystemContracts.MAINNET_CONSOLIDATION_REQUEST)) return null;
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
// carry one) and a recipient whose code reads its balance: BALANCE(EMPTY) POP STOP.
const EmptyAccountDb = struct {
    const EMPTY: input.Address = @splat(0x44);
    const CODE = [_]u8{0x73} ++ EMPTY ++ [_]u8{ 0x31, 0x50, 0x00 };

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

fn deletesEmptyAccount(withdrawals: []const input.Withdrawal) !bool {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var txs = [_]input.TxInput{.{ .from = TEST_SENDER, .to = TEST_RECIPIENT, .nonce = 0, .gas = 100_000, .gas_price = 1 }};
    var env = testEnv();
    env.withdrawals = @constCast(withdrawals);
    var ctx = context_mod.Context(EmptyAccountDb).new(.{}, primitives.SpecId.shanghai);
    defer ctx.journaled_state.deinit();
    ctx.block = transition_mod.buildBlockEnv(env, primitives.SpecId.shanghai);
    const result = try transitionWithContext(arena_state.allocator(), &ctx, .{}, env, &txs, primitives.SpecId.shanghai, 1, SystemContracts.forChainId(1), 0);
    try std.testing.expectEqual(context_mod.ContextError.ok, ctx.ctx_error);
    for (result.deleted_accounts) |a| {
        if (std.mem.eql(u8, &a, &EmptyAccountDb.EMPTY)) return true;
    }
    return false;
}

test "an empty account the block only reads keeps its leaf" {
    try std.testing.expect(!try deletesEmptyAccount(&.{}));
}

test "an empty account touched by a zero-amount withdrawal is deleted" {
    const wd = [_]input.Withdrawal{.{ .index = 0, .validator_index = 0, .address = EmptyAccountDb.EMPTY, .amount = 0 }};
    try std.testing.expect(try deletesEmptyAccount(&wd));
}

test "a state test runs no system calls" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    // PUSH1 1, PUSH1 0, SSTORE, STOP at the EIP-2935 and the post-block request addresses.
    const code = [_]u8{ 0x60, 0x01, 0x60, 0x00, 0x55, 0x00 };
    const history = SystemContracts.MAINNET_HISTORY_STORAGE;
    var pre_alloc: std.AutoHashMapUnmanaged(input.Address, input.AllocAccount) = .{};
    for ([_]input.Address{ history, SystemContracts.MAINNET_WITHDRAWAL_REQUEST, SystemContracts.MAINNET_CONSOLIDATION_REQUEST }) |addr| {
        try pre_alloc.put(a, addr, .{ .nonce = 1, .code = &code });
    }
    var env = testEnv();
    env.parent_hash = @splat(0x44);

    const block = try transition_mod.transition(a, pre_alloc, env, &.{}, .prague, 1, -1);
    try std.testing.expectEqual(@as(?primitives.U256, 1), block.alloc.get(history).?.storage.get(0));

    const state_test = try transition_mod.transitionStateTest(a, pre_alloc, env, &.{}, .prague, 1);
    const slot = if (state_test.alloc.get(history)) |acct| acct.storage.get(0) orelse 0 else 0;
    try std.testing.expectEqual(@as(primitives.U256, 0), slot);
}
