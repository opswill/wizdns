// rules/eval_types.zig - rule engine evaluation result records

const std = @import("std");
const action_mod = @import("action.zig");

pub const RequestEvalResult = struct {
    action: action_mod.ActionResult,
    modified_packet: ?[]u8 = null,
    matched_rule_index: ?usize = null,
    cache_allowed: bool = true,
    forward_target_index: ?u32 = null,

    pub fn deinit(self: RequestEvalResult, allocator: std.mem.Allocator) void {
        if (self.modified_packet) |pkt| allocator.free(pkt);
        self.action.deinit(allocator);
    }
};

pub const RequestActionOutcome = struct {
    action: ?action_mod.ActionResult = null,
    modified_packet: ?[]u8 = null,
    cache_allowed: bool = true,
    forward_target_index: ?u32 = null,
    continue_rule: bool = false,
    first_mark: bool = false,
};

pub const ResponseEvalResult = struct {
    action: ?action_mod.ActionResult = null,
    modified_packet: ?[]u8 = null,
    effective_rcode: ?u16 = null,
    continue_from_index: ?usize = null,
    continue_mark: ?[]const u8 = null,

    pub fn deinit(self: ResponseEvalResult, allocator: std.mem.Allocator) void {
        if (self.modified_packet) |pkt| allocator.free(pkt);
        if (self.action) |action| action.deinit(allocator);
    }
};
