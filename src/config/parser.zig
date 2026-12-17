// Rule match and action semantic parser entrypoints.

const std = @import("std");
const types = @import("types.zig");
const action_config = @import("action_config.zig");
const common = @import("diagnostics.zig");
const edns_config = @import("edns_config.zig");
const match_config = @import("match_config.zig");
const modify_config = @import("modify_config.zig");

const SCOPE = "config.parser";

pub fn parseStringArray(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) ![]const []const u8 {
    return common.parseStringArray(SCOPE, val, allocator, path);
}

pub fn parseEdnsMatch(val: std.json.Value, path: []const u8) !types.EdnsValueMatch {
    return edns_config.parseEdnsMatch(val, path);
}

pub fn parseModifyAction(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.ModifyAction {
    return modify_config.parseModifyAction(val, allocator, path);
}

pub fn parseActions(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) ![]const types.Action {
    return action_config.parseActions(val, allocator, path);
}

pub fn parseRequestMatch(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.RequestMatch {
    return match_config.parseRequestMatch(val, allocator, path);
}

pub fn parseResponseMatch(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.ResponseMatch {
    return match_config.parseResponseMatch(val, allocator, path);
}
