// Rule actions and result ownership.
const std = @import("std");
const types = @import("../config/mod.zig").types;
const dns_match = @import("dns_match.zig");
const logger = @import("../observability/logger.zig");
const edns = @import("../wire/dns/edns/mod.zig");
const packet = @import("../wire/dns/mod.zig");
const packet_builder = packet.builder;

const SCOPE = "rules.action";

pub const ForwardTarget = union(enum) {
    default: void,
    named: []const u8,
};

pub const ActionResult = union(enum) {
    forward: ForwardTarget,
    reject_rcode: u8,
    reject_drop: void,
    reply_response: []u8,

    // Release an owned reply if the caller discards the result.
    pub fn deinit(self: ActionResult, allocator: std.mem.Allocator) void {
        switch (self) {
            .reply_response => |response_packet| allocator.free(response_packet),
            else => {},
        }
    }
};

pub const ModifyContext = struct {
    compiled_ecs: ?edns.EcsOption = null,
    dns_packet: []const u8,
    edns_opt: ?edns.EdnsOpt,
    allocator: std.mem.Allocator,
    request_id: []const u8,
};

/// Each action borrows the previous packet until the replacement and its EDNS view are ready.
pub const PacketEdits = struct {
    pub const EdnsParseMode = enum { none, header_only, full };

    packet: ?[]u8 = null,
    opt: ?edns.EdnsOpt = null,

    pub fn apply(self: *PacketEdits, action: *const types.ModifyAction, initial: ModifyContext, edns_mode: EdnsParseMode) !bool {
        var context = initial;
        if (self.packet) |current| {
            context.dns_packet = current;
            context.edns_opt = self.opt;
        }
        const updated = try executeModifyAction(action, &context) orelse return false;
        errdefer context.allocator.free(updated);
        const opt: ?edns.EdnsOpt = switch (edns_mode) {
            .none => null,
            .header_only => try edns.parser.parseView(updated, null),
            .full => try edns.parseEdnsFromPacket(updated, context.allocator),
        };
        self.deinit(context.allocator);
        self.* = .{ .packet = updated, .opt = opt };
        return true;
    }

    pub fn takePacket(self: *PacketEdits) ?[]u8 {
        const result = self.packet;
        self.packet = null;
        return result;
    }

    pub fn deinit(self: *PacketEdits, allocator: std.mem.Allocator) void {
        if (self.opt) |opt| opt.deinitView(allocator);
        if (self.packet) |bytes| allocator.free(bytes);
    }
};

pub fn parseRcode(rcode_str: []const u8) !u8 {
    const trimmed = std.mem.trim(u8, rcode_str, " \t\r\n");
    if (dns_match.baseCode(trimmed)) |rcode| return rcode;

    logger.err(SCOPE, "RCODE 字符串无效: value={s}", .{trimmed});
    return error.InvalidRcode;
}

fn applyRdataSetOp(
    rdata_modify: types.RdataModify,
    context: *ModifyContext,
    current_packet: *[]const u8,
    modified_packet: *?[]u8,
) !void {
    const request_id = context.request_id;
    logger.debugWithId(SCOPE, request_id, "执行修改动作: kind=rdata", .{});

    const modified = try packet_builder.modifyRdata(
        current_packet.*,
        null,
        null,
        rdata_modify.addr,
        rdata_modify.ttl,
        context.allocator,
    );

    if (modified_packet.*) |old| context.allocator.free(old);
    modified_packet.* = modified;
    current_packet.* = modified;
    logger.debugWithId(SCOPE, request_id, "修改动作完成: kind=rdata packet_len={d}", .{modified.len});
}

fn applyEdnsOps(
    remove_ecs: bool,
    set_ecs: ?[]const u8,
    context: *ModifyContext,
    current_packet: *[]const u8,
    modified_packet: *?[]u8,
) !void {
    if (!remove_ecs and set_ecs == null) return;
    if (remove_ecs and set_ecs == null) {
        const current = context.edns_opt orelse return;
        if (edns.findEdnsOption(&current, .CLIENT_SUBNET) == null) return;
    }

    const request_id = context.request_id;
    logger.debugWithId(SCOPE, request_id, "执行修改动作: kind=edns", .{});

    var current_edns = context.edns_opt;
    const has_edns = current_edns != null;
    var edns_builder = if (has_edns)
        try edns.fromEdns(&current_edns.?, context.allocator)
    else
        edns.EdnsOptBuilder.init(context.allocator);
    defer edns_builder.deinit();

    if (remove_ecs) {
        logger.debugWithId(SCOPE, request_id, "删除 ECS", .{});
        edns_builder.removeEcs();
    }
    if (set_ecs) |cidr_str| {
        logger.debugWithId(SCOPE, request_id, "设置 ECS: value={s}", .{cidr_str});
        const compiled = context.compiled_ecs;
        const ecs_option = compiled orelse try edns.EcsOption.fromCidr(cidr_str, context.allocator);
        defer if (compiled == null) context.allocator.free(ecs_option.address);
        try edns_builder.setEcs(&ecs_option);
    }

    const new_edns = try edns_builder.build();
    defer new_edns.deinitOwned(context.allocator);

    const edns_modified = try packet_builder.modifyEdns(
        current_packet.*,
        &new_edns,
        context.allocator,
    );

    if (modified_packet.*) |old| {
        context.allocator.free(old);
    }

    modified_packet.* = edns_modified;
    current_packet.* = edns_modified;
    logger.debugWithId(SCOPE, request_id, "修改动作完成: kind=edns packet_len={d}", .{edns_modified.len});
}

pub fn executeModifyAction(
    modify_action: *const types.ModifyAction,
    context: *ModifyContext,
) !?[]u8 {
    var modified_packet: ?[]u8 = null;
    errdefer if (modified_packet) |pkt| context.allocator.free(pkt);
    var current_packet = context.dns_packet;

    if (modify_action.set) |set_ops| {
        if (set_ops.rdata) |rdata_modify| {
            try applyRdataSetOp(rdata_modify, context, &current_packet, &modified_packet);
        }
    }

    const remove_ecs = if (modify_action.remove) |remove_ops| remove_ops.edns_ecs else false;
    const set_ecs = if (modify_action.set) |set_ops|
        if (set_ops.edns) |edns_set| edns_set.ecs else null
    else
        null;
    try applyEdnsOps(remove_ecs, set_ecs, context, &current_packet, &modified_packet);

    return modified_packet;
}
