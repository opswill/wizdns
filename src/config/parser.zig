// Rule match and action semantic parser entrypoints.

const std = @import("std");
const action_config = @import("action_config.zig");
const common = @import("diagnostics.zig");
const edns_config = @import("edns_config.zig");
const match_config = @import("match_config.zig");
const modify_config = @import("modify_config.zig");

const SCOPE = "config.parser";

pub const parseEdnsMatch = edns_config.parseEdnsMatch;
pub const parseModifyAction = modify_config.parseModifyAction;
pub const parseActions = action_config.parseActions;
pub const parseRequestMatch = match_config.parseRequestMatch;
pub const parseResponseMatch = match_config.parseResponseMatch;

pub fn parseStringArray(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) ![]const []const u8 {
    return common.parseStringArray(SCOPE, val, allocator, path);
}
