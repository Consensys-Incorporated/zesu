//! CALL-family opcode tests: the gas charged to the caller, the gas handed to the
//! callee and the sub-call inputs, against the EELS `vm/instructions/system.py`
//! (`call`, `callcode`, `delegatecall`, `staticcall`, `generic_call`) and
//! `vm/gas.py` (`calculate_message_call_gas`) of each fork.
//! Each test stops at the suspended sub-call (`interp.pending`) or at the
//! immediate result when no sub-frame runs.
const std = @import("std");
const primitives = @import("primitives");
const database_mod = @import("database");
const context_mod = @import("context");
const state_mod = @import("state");
const bytecode_mod = @import("bytecode");

const Interpreter = @import("../interpreter.zig").Interpreter;
const ExtBytecode = @import("../interpreter.zig").ExtBytecode;
const InputsImpl = @import("../interpreter.zig").InputsImpl;
const Memory = @import("../memory.zig").Memory;
const InstructionContext = @import("../instruction_context.zig").InstructionContext;
const Host = @import("../host.zig").Host;
const host_module = @import("../host.zig");

const call_ops = @import("call.zig");

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;

const U = primitives.U256;
const ALLOC = std.heap.page_allocator;
const MAX_U256: U = std.math.maxInt(U);

/// Executing contract (current_target).
const SELF: primitives.Address = @splat(0xAA);
/// Caller of the executing contract.
const PARENT_CALLER: primitives.Address = @splat(0xCA);
/// An alive EOA (non-zero balance).
const ALIVE: primitives.Address = @splat(0xBB);
/// An address absent from state.
const DEAD: primitives.Address = @splat(0xDD);

const GAS: u64 = 100_000;

const Fixture = struct {
    ctx: context_mod.DefaultContext,
    interp: Interpreter,
    host: Host,

    /// SELF holds `self_balance`, ALIVE holds 1 wei, DEAD does not exist.
    fn init(self: *Fixture, spec: primitives.SpecId, self_balance: U, parent_value: U, depth: usize) !void {
        var db = database_mod.InMemoryDB.init(ALLOC);
        try db.insertAccount(SELF, state_mod.AccountInfo.new(self_balance, 1, primitives.KECCAK_EMPTY, bytecode_mod.Bytecode.new()));
        try db.insertAccount(ALIVE, state_mod.AccountInfo.new(1, 0, primitives.KECCAK_EMPTY, bytecode_mod.Bytecode.new()));
        self.ctx = context_mod.DefaultContext.new(db, spec);
        _ = try self.ctx.journaled_state.loadAccount(SELF);
        self.interp = Interpreter.new(
            Memory.new(),
            ExtBytecode.default(),
            InputsImpl.new(PARENT_CALLER, SELF, parent_value, @as(primitives.Bytes, @constCast(&[_]u8{})), GAS, .call, false, depth),
            false,
            spec,
            GAS,
        );
        self.host = Host.fromCtx(&self.ctx, null);
    }

    fn deinit(self: *Fixture) void {
        self.interp.deinit();
    }

    /// Push CALL/CALLCODE operands (gas on top).
    fn pushCall(self: *Fixture, gas: U, to: primitives.Address, value: U, args_off: U, args_size: U, ret_off: U, ret_size: U) void {
        const s = &self.interp.stack;
        s.pushUnsafe(ret_size);
        s.pushUnsafe(ret_off);
        s.pushUnsafe(args_size);
        s.pushUnsafe(args_off);
        s.pushUnsafe(value);
        s.pushUnsafe(host_module.addressToU256(to));
        s.pushUnsafe(gas);
    }

    /// Push DELEGATECALL/STATICCALL operands (gas on top).
    fn pushNoValue(self: *Fixture, gas: U, to: primitives.Address) void {
        const s = &self.interp.stack;
        s.pushUnsafe(0); // ret_size
        s.pushUnsafe(0); // ret_off
        s.pushUnsafe(0); // args_size
        s.pushUnsafe(0); // args_off
        s.pushUnsafe(host_module.addressToU256(to));
        s.pushUnsafe(gas);
    }

    fn run(self: *Fixture, comptime op: fn (*InstructionContext) void) void {
        var ic = InstructionContext{ .interpreter = &self.interp, .host = &self.host };
        op(&ic);
    }

    fn pendingInputs(self: *Fixture) !host_module.CallInputs {
        return switch (self.interp.pending) {
            .call => |pc| pc.inputs,
            else => error.NoPendingCall,
        };
    }
};

// ---------------------------------------------------------------------------
// Prague (EIP-2929 access costs, EIP-150 63/64 rule)
// ---------------------------------------------------------------------------

// prague call: access_gas_cost = COLD_ACCOUNT_ACCESS (2600); calculate_message_call_gas:
// sub_call = min(gas, L - L // 64) with L = 100000 - 2600 = 97400 → 95879; cost = 95879 + 2600.
test "CALL (Prague): cold target, no value, forwards all but 1/64 of the rest" {
    var f: Fixture = undefined;
    try f.init(.prague, 0, 0, 0);
    defer f.deinit();
    f.pushCall(MAX_U256, ALIVE, 0, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    try expect(f.interp.bytecode.isNotEnd());
    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 95_879), inputs.gas_limit);
    try expectEqual(@as(u64, 1_521), f.interp.gas.remaining);
    try expectEqual(ALIVE, inputs.target);
    try expectEqual(ALIVE, inputs.callee);
    try expectEqual(SELF, inputs.caller);
    try expect(!inputs.is_static);
}

// prague call: `to in evm.accessed_addresses` → WARM_ACCESS (100); L = 99900 → 98340.
test "CALL (Prague): warm target charges WARM_ACCESS" {
    var f: Fixture = undefined;
    try f.init(.prague, 0, 0, 0);
    defer f.deinit();
    _ = try f.ctx.journaled_state.loadAccount(ALIVE);
    f.pushCall(MAX_U256, ALIVE, 0, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 98_340), inputs.gas_limit);
    try expectEqual(@as(u64, 1_560), f.interp.gas.remaining);
}

// calculate_message_call_gas: min(gas, max_message_call_gas(...)) keeps a smaller request.
test "CALL (Prague): gas operand below the 63/64 cap is forwarded as is" {
    var f: Fixture = undefined;
    try f.init(.prague, 0, 0, 0);
    defer f.deinit();
    f.pushCall(5_000, ALIVE, 0, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 5_000), inputs.gas_limit);
    try expectEqual(@as(u64, GAS - 2_600 - 5_000), f.interp.gas.remaining);
}

// prague call: value > 0 to a dead account adds NEW_ACCOUNT (25000) and CALL_VALUE (9000);
// L = 100000 - 36600 = 63400 → 62410 charged, callee gets 62410 + CALL_STIPEND (2300).
test "CALL (Prague): value to a non-existent account pays NEW_ACCOUNT and gives the stipend" {
    var f: Fixture = undefined;
    try f.init(.prague, 1_000_000, 0, 0);
    defer f.deinit();
    f.pushCall(MAX_U256, DEAD, 7, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 64_710), inputs.gas_limit);
    try expectEqual(@as(u64, 990), f.interp.gas.remaining);
    try expectEqual(@as(U, 7), inputs.value);
}

// prague call: is_account_alive(to) → create_gas_cost = 0; extra = 2600 + 9000;
// L = 88400 → 87019 charged, callee gets 87019 + 2300.
test "CALL (Prague): value to an alive account pays CALL_VALUE only" {
    var f: Fixture = undefined;
    try f.init(.prague, 1_000_000, 0, 0);
    defer f.deinit();
    f.pushCall(MAX_U256, ALIVE, 7, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 89_319), inputs.gas_limit);
    try expectEqual(@as(u64, 1_381), f.interp.gas.remaining);
}

// prague call: sender_balance < value → push 0, return_data = b"",
// gas_left += message_call_gas.sub_call (forwarded + stipend): 100000 - 11600 + 2300.
test "CALL (Prague): value above the balance pushes 0 and refunds the forwarded gas plus stipend" {
    var f: Fixture = undefined;
    try f.init(.prague, 6, 0, 0);
    defer f.deinit();
    f.pushCall(MAX_U256, ALIVE, 7, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    try expect(f.interp.bytecode.isNotEnd());
    try expect(f.interp.pending == .none);
    try expectEqual(@as(U, 0), f.interp.stack.popUnsafe());
    try expectEqual(@as(u64, 90_700), f.interp.gas.remaining);
    try expectEqual(@as(usize, 0), f.interp.return_data.data.len);
}

// generic_call: depth + 1 > STACK_DEPTH_LIMIT (1024) → gas_left += params.gas, push 0.
test "CALL (Prague): at depth 1024 pushes 0 and refunds the forwarded gas" {
    var f: Fixture = undefined;
    try f.init(.prague, 0, 0, 1024);
    defer f.deinit();
    f.pushCall(MAX_U256, ALIVE, 0, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    try expect(f.interp.bytecode.isNotEnd());
    try expect(f.interp.pending == .none);
    try expectEqual(@as(U, 0), f.interp.stack.popUnsafe());
    try expectEqual(@as(u64, GAS - 2_600), f.interp.gas.remaining);
}

// calculate_gas_extend_memory over [(0, 32), (64, 32)] → 96 bytes, 3 words:
// 3 * 3 + 3^2 // 512 = 9. The 63/64 cap applies after it: L = 100000 - 9 - 2600 = 97391 → 95870.
test "CALL (Prague): memory expansion for the args and return ranges is paid before the 63/64 cap" {
    var f: Fixture = undefined;
    try f.init(.prague, 0, 0, 0);
    defer f.deinit();
    f.pushCall(MAX_U256, ALIVE, 0, 0, 32, 64, 32);
    f.run(call_ops.opCall);

    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 95_870), inputs.gas_limit);
    try expectEqual(@as(u64, 1_521), f.interp.gas.remaining);
    try expectEqual(@as(usize, 96), f.interp.memory.size());
    try expectEqual(@as(usize, 32), inputs.data.len);
}

// prague call: `if evm.message.is_static and value != U256(0): raise WriteInStaticContext`.
test "CALL (Prague): value in a static context halts" {
    var f: Fixture = undefined;
    try f.init(.prague, 1_000_000, 0, 0);
    defer f.deinit();
    f.interp.runtime_flags.is_static = true;
    f.pushCall(MAX_U256, ALIVE, 1, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    try expect(!f.interp.bytecode.isNotEnd());
    try expectEqual(.invalid_static, f.interp.result);
}

// generic_call: is_static = params.is_staticcall or evm.message.is_static.
test "CALL (Prague): zero value in a static context runs a static sub-call" {
    var f: Fixture = undefined;
    try f.init(.prague, 1_000_000, 0, 0);
    defer f.deinit();
    f.interp.runtime_flags.is_static = true;
    f.pushCall(MAX_U256, ALIVE, 0, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    try expect(f.interp.bytecode.isNotEnd());
    const inputs = try f.pendingInputs();
    try expect(inputs.is_static);
    try expectEqual(@as(u64, 95_879), inputs.gas_limit);
}

// prague callcode: to = current_target; no NEW_ACCOUNT term; extra = 2600 + CALL_VALUE;
// L = 88400 → 87019, callee gets 87019 + 2300; caller = current_target.
test "CALLCODE (Prague): value to a non-existent code address pays no NEW_ACCOUNT, runs in SELF" {
    var f: Fixture = undefined;
    try f.init(.prague, 1_000_000, 0, 0);
    defer f.deinit();
    f.pushCall(MAX_U256, DEAD, 7, 0, 0, 0, 0);
    f.run(call_ops.opCallcode);

    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 89_319), inputs.gas_limit);
    try expectEqual(@as(u64, 1_381), f.interp.gas.remaining);
    try expectEqual(SELF, inputs.target);
    try expectEqual(DEAD, inputs.callee);
    try expectEqual(SELF, inputs.caller);
    try expectEqual(@as(U, 7), inputs.value);
}

// prague delegatecall: calculate_message_call_gas(U256(0), ...) → no stipend; value =
// message.value, caller = message.caller, to = current_target.
test "DELEGATECALL (Prague): keeps the parent's caller and value, no stipend" {
    var f: Fixture = undefined;
    try f.init(.prague, 1_000_000, 77, 0);
    defer f.deinit();
    f.pushNoValue(MAX_U256, ALIVE);
    f.run(call_ops.opDelegatecall);

    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 95_879), inputs.gas_limit);
    try expectEqual(@as(u64, 1_521), f.interp.gas.remaining);
    try expectEqual(PARENT_CALLER, inputs.caller);
    try expectEqual(SELF, inputs.target);
    try expectEqual(ALIVE, inputs.callee);
    try expectEqual(@as(U, 77), inputs.value);
    try expect(!inputs.is_static);
}

// prague staticcall: value = 0, is_staticcall = True, caller = current_target.
test "STATICCALL (Prague): static sub-call with zero value" {
    var f: Fixture = undefined;
    try f.init(.prague, 1_000_000, 77, 0);
    defer f.deinit();
    f.pushNoValue(MAX_U256, ALIVE);
    f.run(call_ops.opStaticcall);

    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 95_879), inputs.gas_limit);
    try expectEqual(@as(u64, 1_521), f.interp.gas.remaining);
    try expectEqual(SELF, inputs.caller);
    try expectEqual(ALIVE, inputs.target);
    try expectEqual(@as(U, 0), inputs.value);
    try expect(inputs.is_static);
}

// ---------------------------------------------------------------------------
// Pre-Berlin forks
// ---------------------------------------------------------------------------

// tangerine_whistle call: extra = OPCODE_CALL_BASE (700); L = 99300 → 97749.
test "CALL (Tangerine Whistle): flat 700 and the 63/64 cap" {
    var f: Fixture = undefined;
    try f.init(.tangerine, 0, 0, 0);
    defer f.deinit();
    f.pushCall(MAX_U256, ALIVE, 0, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 97_749), inputs.gas_limit);
    try expectEqual(@as(u64, 1_551), f.interp.gas.remaining);
}

// tangerine_whistle call: create_gas_cost = NEW_ACCOUNT whenever not account_exists(to),
// even with zero value; extra = 700 + 25000, L = 74300 → 73140.
test "CALL (Tangerine Whistle): zero value to a non-existent account pays NEW_ACCOUNT" {
    var f: Fixture = undefined;
    try f.init(.tangerine, 0, 0, 0);
    defer f.deinit();
    f.pushCall(MAX_U256, DEAD, 0, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 73_140), inputs.gas_limit);
    try expectEqual(@as(u64, 1_160), f.interp.gas.remaining);
}

// spurious_dragon call (EIP-161): create_gas_cost = 0 when value == 0; extra = 700.
test "CALL (Spurious Dragon): zero value to a non-existent account pays no NEW_ACCOUNT" {
    var f: Fixture = undefined;
    try f.init(.spurious_dragon, 0, 0, 0);
    defer f.deinit();
    f.pushCall(MAX_U256, DEAD, 0, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 97_749), inputs.gas_limit);
    try expectEqual(@as(u64, 1_551), f.interp.gas.remaining);
}

// homestead calculate_message_call_gas: cost = OPCODE_CALL_BASE (40) + gas, no 63/64 cap,
// so the whole remaining 99960 can be forwarded.
test "CALL (Homestead): forwards the full gas operand when it fits" {
    var f: Fixture = undefined;
    try f.init(.homestead, 0, 0, 0);
    defer f.deinit();
    f.pushCall(99_960, ALIVE, 0, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    try expect(f.interp.bytecode.isNotEnd());
    const inputs = try f.pendingInputs();
    try expectEqual(@as(u64, 99_960), inputs.gas_limit);
    try expectEqual(@as(u64, 0), f.interp.gas.remaining);
}

// homestead: charge_gas(40 + gas) with gas = 99961 > gas_left - 40 → OutOfGasError.
test "CALL (Homestead): a gas operand above what is left halts out of gas" {
    var f: Fixture = undefined;
    try f.init(.homestead, 0, 0, 0);
    defer f.deinit();
    f.pushCall(99_961, ALIVE, 0, 0, 0, 0, 0);
    f.run(call_ops.opCall);

    try expect(!f.interp.bytecode.isNotEnd());
    try expectEqual(.out_of_gas, f.interp.result);
}
