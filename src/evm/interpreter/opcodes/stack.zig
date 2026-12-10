const std = @import("std");
const primitives = @import("primitives");
const InstructionContext = @import("../instruction_context.zig").InstructionContext;
const InstructionFn = @import("../instruction_context.zig").InstructionFn;

/// POP opcode (0x50): Remove top item from stack
/// Stack: [a] -> []   Gas: 2 (G_BASE, charged by dispatch)
pub fn opPop(ctx: *InstructionContext) void {
    const stack = &ctx.interpreter.stack;
    if (!stack.hasItems(1)) {
        ctx.interpreter.halt(.stack_underflow);
        return;
    }
    stack.shrinkUnsafe(1);
}

/// PUSH0 opcode (0x5F): Push 0 onto stack (Shanghai+)
/// Stack: [] -> [0]   Gas: 2 (G_BASE, charged by dispatch)
pub fn opPush0(ctx: *InstructionContext) void {
    const stack = &ctx.interpreter.stack;
    if (!stack.hasSpace(1)) {
        ctx.interpreter.halt(.stack_overflow);
        return;
    }
    stack.pushUnsafe(0);
}

/// PUSH1..PUSH32 body: reads n immediate bytes (zero-filled past the end of code),
/// pushes them as a big-endian U256, advances PC by n.
pub inline fn opPushNImpl(ctx: *InstructionContext, comptime n: u8) void {
    const stack = &ctx.interpreter.stack;
    if (!stack.hasSpace(1)) {
        ctx.interpreter.halt(.stack_overflow);
        return;
    }
    // `bytes()` is the unpadded code, so the immediate may run past the end.
    var buf: [32]u8 = .{0} ** 32;
    const ext = &ctx.interpreter.bytecode;
    const bytes = ext.bytes();
    const pc = ext.pc;
    if (pc + n <= bytes.len) {
        @memcpy(buf[32 - n ..], bytes[pc .. pc + n]);
    } else if (pc < bytes.len) {
        const available = bytes.len - pc;
        @memcpy(buf[32 - n .. 32 - n + available], bytes[pc..]);
    }
    const U = primitives.U256;
    const value: U = (@as(U, std.mem.readInt(u64, buf[0..8], .big)) << 192) |
        (@as(U, std.mem.readInt(u64, buf[8..16], .big)) << 128) |
        (@as(U, std.mem.readInt(u64, buf[16..24], .big)) << 64) |
        @as(U, std.mem.readInt(u64, buf[24..32], .big));
    stack.pushUnsafe(value);
    ctx.interpreter.bytecode.relativeJump(n);
}

/// Table handler for PUSHn. runDispatch inlines PUSH1..PUSH32 itself.
pub fn makePushFn(comptime n: u8) InstructionFn {
    return struct {
        fn op(ctx: *InstructionContext) void {
            opPushNImpl(ctx, n);
        }
    }.op;
}

/// DUP1..DUP16 body.
pub inline fn opDupNImpl(ctx: *InstructionContext, comptime n: u8) void {
    const stack = &ctx.interpreter.stack;
    if (!stack.hasItems(n)) {
        ctx.interpreter.halt(.stack_underflow);
        return;
    }
    if (!stack.hasSpace(1)) {
        ctx.interpreter.halt(.stack_overflow);
        return;
    }
    stack.dupUnsafe(n);
}

/// Table handler for DUPn: duplicates the nth item (1-indexed from top).
/// runDispatch inlines DUP1..DUP16 itself.
pub fn makeDupFn(comptime n: u8) InstructionFn {
    return struct {
        fn op(ctx: *InstructionContext) void {
            opDupNImpl(ctx, n);
        }
    }.op;
}

/// SWAP1..SWAP16 body.
pub inline fn opSwapNImpl(ctx: *InstructionContext, comptime n: u8) void {
    const stack = &ctx.interpreter.stack;
    if (!stack.hasItems(n + 1)) {
        ctx.interpreter.halt(.stack_underflow);
        return;
    }
    stack.swapUnsafe(n);
}

/// Table handler for SWAPn: swaps the top with the (n+1)th item.
/// runDispatch inlines SWAP1..SWAP16 itself.
pub fn makeSwapFn(comptime n: u8) InstructionFn {
    return struct {
        fn op(ctx: *InstructionContext) void {
            opSwapNImpl(ctx, n);
        }
    }.op;
}

/// EIP-8024 decode_single: the depth for a DUPN/SWAPN immediate, or null for the invalid
/// immediates 91..=127. Valid immediates decode to 17..=235.
pub inline fn decodeSingle(imm: u8) ?usize {
    if (imm > 90 and imm < 128) return null;
    return (@as(usize, imm) + 145) % 256;
}

pub const DepthPair = struct { n: usize, m: usize };

/// EIP-8024 decode_pair: the two depths (n < m) for an EXCHANGE immediate, or null for
/// the invalid immediates 82..=127.
pub inline fn decodePair(imm: u8) ?DepthPair {
    if (imm >= 82 and imm <= 127) return null;
    const k: usize = @as(usize, imm) ^ 143;
    const q = k >> 4;
    const r = k & 0xF;
    return if (q < r) .{ .n = q + 1, .m = r + 1 } else .{ .n = r + 1, .m = 29 - q };
}

/// DUPN (0xE6, EIP-8024, Amsterdam+): duplicates the item at depth decodeSingle(imm).
/// Gas: 3 (G_VERYLOW, charged by dispatch). runDispatch inlines it on forks that have it.
pub fn opDupN(ctx: *InstructionContext) void {
    const stack = &ctx.interpreter.stack;
    const imm = ctx.interpreter.bytecode.readImmediate();
    ctx.interpreter.bytecode.relativeJump(1);
    const n = decodeSingle(imm) orelse {
        ctx.interpreter.halt(.invalid_opcode);
        return;
    };
    if (!stack.hasItems(n)) {
        ctx.interpreter.halt(.stack_underflow);
        return;
    }
    if (!stack.hasSpace(1)) {
        ctx.interpreter.halt(.stack_overflow);
        return;
    }
    stack.dupUnsafe(n);
}

/// SWAPN (0xE7, EIP-8024, Amsterdam+): swaps the top with the item at 0-indexed depth
/// decodeSingle(imm). Gas: 3 (G_VERYLOW, charged by dispatch). runDispatch inlines it on
/// forks that have it.
pub fn opSwapN(ctx: *InstructionContext) void {
    const stack = &ctx.interpreter.stack;
    const imm = ctx.interpreter.bytecode.readImmediate();
    ctx.interpreter.bytecode.relativeJump(1);
    const n = decodeSingle(imm) orelse {
        ctx.interpreter.halt(.invalid_opcode);
        return;
    };
    if (!stack.hasItems(n + 1)) {
        ctx.interpreter.halt(.stack_underflow);
        return;
    }
    stack.swapUnsafe(n);
}

/// EXCHANGE (0xE8, EIP-8024, Amsterdam+): swaps the items at depths n and m below the
/// top, from decodePair(imm); needs m + 1 items. Gas: 3 (G_VERYLOW, charged by
/// dispatch). runDispatch inlines it on forks that have it.
pub fn opExchange(ctx: *InstructionContext) void {
    const stack = &ctx.interpreter.stack;
    const imm = ctx.interpreter.bytecode.readImmediate();
    ctx.interpreter.bytecode.relativeJump(1);
    const d = decodePair(imm) orelse {
        ctx.interpreter.halt(.invalid_opcode);
        return;
    };
    if (!stack.hasItems(d.m + 1)) {
        ctx.interpreter.halt(.stack_underflow);
        return;
    }
    const top_idx = stack.length - 1;
    const tmp = stack.data[top_idx - d.n];
    stack.data[top_idx - d.n] = stack.data[top_idx - d.m];
    stack.data[top_idx - d.m] = tmp;
}

test {
    _ = @import("stack_tests.zig");
}
