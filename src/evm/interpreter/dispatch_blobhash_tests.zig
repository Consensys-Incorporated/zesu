//! `runDispatch` inlines BLOBHASH (EIP-4844) behind its Cancun gate. These tests run it
//! through the dispatch loop against EELS `blob_hash` (vm/instructions/environment.py):
//! the versioned hash at the index, zero past the end, 3 gas; and check that a closed
//! gate and a hostless frame still reach the table's handler.

const std = @import("std");
const primitives = @import("primitives");
const bytecode_mod = @import("bytecode");
const database_mod = @import("database");
const context_mod = @import("context");
const interpreter_mod = @import("interpreter.zig");
const protocol_schedule = @import("protocol_schedule.zig");
const Host = @import("host.zig").Host;
const Interpreter = interpreter_mod.Interpreter;
const ExtBytecode = interpreter_mod.ExtBytecode;
const InputsImpl = interpreter_mod.InputsImpl;
const InstructionResult = @import("instruction_result.zig").InstructionResult;
const Memory = @import("memory.zig").Memory;

const expectEqual = std.testing.expectEqual;
const U = primitives.U256;
const GAS: u64 = 1_000_000;

const HASH0: primitives.Hash = [_]u8{0x01} ++ @as([30]u8, @splat(0xA0)) ++ [_]u8{0x0F};
const HASH1: primitives.Hash = [_]u8{0x01} ++ @as([31]u8, @splat(0xB1));

const Run = struct {
    result: InstructionResult,
    top: ?U,
    gas_used: u64,
};

/// Runs `code` with a host whose transaction carries `hashes` (null: not a blob tx).
fn runWith(code: []const u8, spec: primitives.SpecId, hashes: ?[]primitives.Hash) Run {
    var ctx = context_mod.DefaultContext.new(database_mod.InMemoryDB.init(std.heap.page_allocator), spec);
    if (hashes) |h| {
        var list = std.ArrayList(primitives.Hash).initBuffer(h);
        list.items.len = h.len;
        ctx.tx.blob_hashes = list;
    }
    var interp = Interpreter.new(
        Memory.new(),
        ExtBytecode.newOwned(bytecode_mod.Bytecode.newLegacy(code)),
        InputsImpl.default(),
        false,
        spec,
        GAS,
    );
    defer interp.deinit();
    var host = Host.fromCtx(&ctx, null);
    const table = protocol_schedule.makeInstructionTable(spec);
    const result = interp.runWithHost(&table, &host);
    return .{
        .result = result,
        .top = if (interp.stack.len() == 1) interp.stack.peekUnsafe(0) else null,
        .gas_used = GAS - interp.gas.remaining,
    };
}

fn word(h: primitives.Hash) U {
    return std.mem.readInt(U, &h, .big);
}

// PUSH1 <index> BLOBHASH: PUSH1 is 3 gas, BLOBHASH 3 (EIP-4844 HASH_OPCODE_GAS).
fn blobhashAt(index: u8) [3]u8 {
    return .{ 0x60, index, 0x49 };
}

test "dispatch blobhash: an index inside the list pushes that versioned hash" {
    var hashes = [_]primitives.Hash{ HASH0, HASH1 };
    const r0 = runWith(&blobhashAt(0), .amsterdam, &hashes);
    try expectEqual(.stop, r0.result);
    try expectEqual(@as(?U, word(HASH0)), r0.top);
    try expectEqual(@as(u64, 6), r0.gas_used);

    const r1 = runWith(&blobhashAt(1), .cancun, &hashes);
    try expectEqual(.stop, r1.result);
    try expectEqual(@as(?U, word(HASH1)), r1.top);
}

test "dispatch blobhash: an index past the list, or a tx without blobs, pushes zero" {
    var hashes = [_]primitives.Hash{HASH0};
    const past = runWith(&blobhashAt(1), .amsterdam, &hashes);
    try expectEqual(.stop, past.result);
    try expectEqual(@as(?U, 0), past.top);
    try expectEqual(@as(u64, 6), past.gas_used);

    const none = runWith(&blobhashAt(0), .amsterdam, null);
    try expectEqual(.stop, none.result);
    try expectEqual(@as(?U, 0), none.top);
}

test "dispatch blobhash: an index above 2^64 pushes zero" {
    var hashes = [_]primitives.Hash{HASH0};
    // PUSH9 0x01 00..00 (2^64) BLOBHASH; the low 64 bits are 0, a valid index.
    const code = [_]u8{ 0x68, 0x01 } ++ @as([8]u8, @splat(0)) ++ [_]u8{0x49};
    const got = runWith(&code, .amsterdam, &hashes);
    try expectEqual(.stop, got.result);
    try expectEqual(@as(?U, 0), got.top);
}

test "dispatch blobhash: an empty stack underflows" {
    var hashes = [_]primitives.Hash{HASH0};
    const got = runWith(&.{0x49}, .amsterdam, &hashes);
    try expectEqual(.stack_underflow, got.result);
    try expectEqual(GAS, got.gas_used);
}

test "dispatch blobhash: before Cancun the opcode is invalid" {
    var hashes = [_]primitives.Hash{HASH0};
    const got = runWith(&blobhashAt(0), .shanghai, &hashes);
    try expectEqual(.invalid_opcode, got.result);
}

test "dispatch blobhash: a hostless frame takes the table handler" {
    var interp = Interpreter.new(
        Memory.new(),
        ExtBytecode.newOwned(bytecode_mod.Bytecode.newLegacy(&blobhashAt(0))),
        InputsImpl.default(),
        false,
        .amsterdam,
        GAS,
    );
    defer interp.deinit();
    const table = protocol_schedule.makeInstructionTable(.amsterdam);
    try expectEqual(.invalid_opcode, interp.run(&table));
}
