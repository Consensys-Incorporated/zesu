//! `runDispatch` runs a lean loop that skips the gas test of pushing opcodes while a gas
//! reserve is held back, and a checked loop for the rest. These tests run bytecode at
//! gas limits on both sides of the reserve and compare with `step`, which charges every
//! opcode through the instruction table.

const std = @import("std");
const primitives = @import("primitives");
const bytecode_mod = @import("bytecode");
const interpreter_mod = @import("interpreter.zig");
const protocol_schedule = @import("protocol_schedule.zig");
const Interpreter = interpreter_mod.Interpreter;
const ExtBytecode = interpreter_mod.ExtBytecode;
const InputsImpl = interpreter_mod.InputsImpl;
const Memory = @import("memory.zig").Memory;

const expectEqual = std.testing.expectEqual;
const U = primitives.U256;

fn newInterp(code: []const u8, gas: u64) Interpreter {
    return Interpreter.new(
        Memory.new(),
        ExtBytecode.newOwned(bytecode_mod.Bytecode.newLegacy(code)),
        InputsImpl.default(),
        false,
        .amsterdam,
        gas,
    );
}

fn expectSameAsStep(code: []const u8, gas: u64) !void {
    const table = protocol_schedule.makeInstructionTable(.amsterdam);

    var fast = newInterp(code, gas);
    defer fast.deinit();
    const fast_result = fast.run(&table);

    var slow = newInterp(code, gas);
    defer slow.deinit();
    while (slow.bytecode.isNotEnd()) slow.step(&table);

    try expectEqual(slow.result, fast_result);
    try expectEqual(slow.gas.remaining, fast.gas.remaining);
    try expectEqual(slow.bytecode.pc, fast.bytecode.pc);
    try expectEqual(slow.memory.size(), fast.memory.size());
    try expectEqual(slow.stack.len(), fast.stack.len());
    for (0..slow.stack.len()) |i| try expectEqual(slow.stack.peekUnsafe(i), fast.stack.peekUnsafe(i));
}

/// Every gas limit near zero and around the reserve, then a sparse sweep above it.
fn sweep(code: []const u8) !void {
    var gas: u64 = 0;
    while (gas < 64) : (gas += 1) try expectSameAsStep(code, gas);
    gas = 4000;
    while (gas < 4200) : (gas += 1) try expectSameAsStep(code, gas);
    gas = 7100;
    while (gas < 7300) : (gas += 1) try expectSameAsStep(code, gas);
    gas = 64;
    while (gas < 20_000) : (gas += 61) try expectSameAsStep(code, gas);
}

test "dispatch gas: a full stack of pushes, then overflow" {
    // 1025 x PUSH1 1: the last one overflows unless gas runs out first.
    var code: [2050]u8 = undefined;
    for (0..1025) |i| {
        code[2 * i] = 0x60;
        code[2 * i + 1] = 0x01;
    }
    try sweep(&code);
}

test "dispatch gas: DUP, PUSH0 and environment pushes fill the stack" {
    // PUSH0, then 1100 x (DUP1 | CALLDATASIZE | PC | GAS).
    var code: [1101]u8 = undefined;
    code[0] = 0x5F;
    const pushers = [_]u8{ 0x80, 0x36, 0x58, 0x5A };
    for (1..code.len) |i| code[i] = pushers[i % pushers.len];
    try sweep(&code);
}

test "dispatch gas: JUMP loop until out of gas" {
    // 0: JUMPDEST  1: GAS  2: POP  3: PUSH1 1  5: PUSH1 2  7: ADD  8: POP  9: PUSH1 0  11: JUMP
    try sweep(&.{ 0x5B, 0x5A, 0x50, 0x60, 0x01, 0x60, 0x02, 0x01, 0x50, 0x60, 0x00, 0x56 });
}

test "dispatch gas: JUMPI loop that keeps what GAS pushed" {
    // 0: JUMPDEST  1: GAS  2: DUP1  3: PUSH1 0  5: JUMPI (always taken: gas left is non-zero)
    try sweep(&.{ 0x5B, 0x5A, 0x80, 0x60, 0x00, 0x57 });
}

test "dispatch gas: memory expansion spends the reserve inside a handler" {
    // 0: JUMPDEST  1: PUSH0  2: MSIZE  3: MSTORE  4: PUSH1 0  6: JUMP
    try sweep(&.{ 0x5B, 0x5F, 0x59, 0x52, 0x60, 0x00, 0x56 });
}

test "dispatch gas: pushes after a handler spent the reserve" {
    // 0: PUSH0  1: PUSH2 0x3000  4: MSTORE (1444 gas of expansion)  5: 1020 x PUSH1 1
    var code: [5 + 2040]u8 = undefined;
    @memcpy(code[0..5], &[_]u8{ 0x5F, 0x61, 0x30, 0x00, 0x52 });
    for (0..1020) |i| {
        code[5 + 2 * i] = 0x60;
        code[6 + 2 * i] = 0x01;
    }
    try sweep(&code);
}

test "dispatch gas: table-dispatched opcode in a loop" {
    // 0: JUMPDEST  1: PUSH1 7  3: PUSH1 9  5: DIV  6: POP  7: PUSH1 0  9: JUMP
    try sweep(&.{ 0x5B, 0x60, 0x07, 0x60, 0x09, 0x04, 0x50, 0x60, 0x00, 0x56 });
}

test "dispatch gas: GAS pushes the gas left after its own charge" {
    const table = protocol_schedule.makeInstructionTable(.amsterdam);
    // G_BASE = 2. Limits: below the reserve, above it, and above what a signed word holds.
    for ([_]u64{ 100, 100_000, std.math.maxInt(u64) }) |limit| {
        var interp = newInterp(&.{0x5A}, limit);
        defer interp.deinit();
        try expectEqual(.stop, interp.run(&table));
        try expectEqual(@as(U, limit - 2), interp.stack.peekUnsafe(0));
        try expectEqual(limit - 2, interp.gas.remaining);
    }
}
