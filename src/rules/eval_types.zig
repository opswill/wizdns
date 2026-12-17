// rules/eval_types.zig - rule engine evaluation result records

const std = @import("std");
const action_mod = @import("action.zig");

pub const RequestEvalResult = struct {
    action: action_mod.ActionResult,
    modified_packet: ?[]u8 = null, // 如果有 modify action，这里是修改后的包
    matched_rule_index: ?usize = null, // 匹配的规则索引（用于响应阶段精确定位）

    pub fn deinit(self: RequestEvalResult, allocator: std.mem.Allocator) void {
        if (self.modified_packet) |pkt| allocator.free(pkt);
        self.action.deinit(allocator);
    }
};

pub const RequestActionOutcome = struct {
    action: ?action_mod.ActionResult = null,
    modified_packet: ?[]u8 = null,
    continue_rule: bool = false,
};

pub const ResponseEvalResult = struct {
    action: ?action_mod.ActionResult, // null 表示 accept
    modified_packet: ?[]u8, // 修改后的包（由调用方负责释放）
    effective_rcode: ?u16 = null,
    continue_rule: bool = false,
    continue_from_index: ?usize = null, // continue 时从哪个规则索引继续（不再返回 ActionResult.continue）
    continue_mark: ?[]const u8 = null,

    pub fn deinit(self: ResponseEvalResult, allocator: std.mem.Allocator) void {
        if (self.modified_packet) |pkt| allocator.free(pkt);
        if (self.action) |action| action.deinit(allocator);
    }
};
