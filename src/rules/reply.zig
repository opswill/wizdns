// Reply action response builders shared by request/response rule phases.

const std = @import("std");
const types = @import("../config/mod.zig").types;
const packet = @import("../wire/dns/mod.zig");
const ResourceManager = @import("../resources/mod.zig").ResourceManager;
const resource_types = @import("../resources/mod.zig").types;
const action_mod = @import("action.zig");
const rules_log = @import("logging.zig");
const QueryType = packet.rr_types.QueryType;
const metrics_observe = @import("metrics_observe.zig");

const SCOPE = "rules.engine";

fn replyFlagsFromConfig(cfg: ?types.ReplyFlags) packet.ReplyFlags {
    return .{
        .aa = if (cfg) |f| (f.aa orelse false) else false,
        .ra = if (cfg) |f| (f.ra orelse false) else false,
        .ad = if (cfg) |f| (f.ad orelse false) else false,
        .cd = if (cfg) |f| (f.cd orelse false) else false,
    };
}

pub fn buildFromSections(
    rep: types.ReplyAction,
    compiled_rcode: ?u8,
    current_packet: []const u8,
    qtype: u16,
    allocator: std.mem.Allocator,
) ![]u8 {
    const rcode = compiled_rcode orelse try action_mod.parseRcode(rep.rcode);

    const answer_raw = rep.answer orelse &.{};
    const authority_raw = rep.authority orelse &.{};
    const additional_raw = rep.additional orelse &.{};

    const answer = try filterZoneRecordsStrict(answer_raw, qtype, allocator);
    defer if (answer.ptr != answer_raw.ptr) allocator.free(answer);
    const authority = try filterZoneRecordsStrict(authority_raw, qtype, allocator);
    defer if (authority.ptr != authority_raw.ptr) allocator.free(authority);
    const additional = try filterZoneRecordsStrict(additional_raw, qtype, allocator);
    defer if (additional.ptr != additional_raw.ptr) allocator.free(additional);

    return packet.buildReplyResponse(
        current_packet,
        rcode,
        replyFlagsFromConfig(rep.flags),
        answer,
        authority,
        additional,
        allocator,
    );
}

pub fn buildFromResource(
    resource_manager: ?*ResourceManager,
    bound_resource: ?*resource_types.Resource,
    rep: types.ReplyAction,
    res_name: []const u8,
    query_domain: []const u8,
    qtype: u16,
    query_packet: []const u8,
    request_id: ?[]const u8,
    allocator: std.mem.Allocator,
) !action_mod.ActionResult {
    const res_mgr = resource_manager orelse {
        rules_log.errWithOptionalId(SCOPE, request_id, "reply(resource) 资源管理器未初始化", .{});
        return error.ResourceManagerNotInitialized;
    };

    const result = (if (bound_resource) |resource|
        res_mgr.buildReplyFromBoundResource(
            resource,
            query_domain,
            qtype,
            query_packet,
            replyFlagsFromConfig(rep.flags),
            rep.ttl,
            allocator,
        )
    else
        res_mgr.buildReplyFromResource(
            res_name,
            query_domain,
            qtype,
            query_packet,
            replyFlagsFromConfig(rep.flags),
            rep.ttl,
            allocator,
        )) catch |err| {
        rules_log.errWithOptionalId(SCOPE, request_id, "reply(resource) 构建失败: resource={s} error={s}", .{ res_name, @errorName(err) });
        return err;
    };

    switch (result) {
        .response => |response| {
            metrics_observe.noteAction(.reply);
            return .{ .reply_response = response };
        },
        .nxdomain => {
            rules_log.debugWithOptionalId(SCOPE, request_id, "reply(resource) 未命中: resource={s} domain={s} qtype={d} action=return_nxdomain", .{ res_name, query_domain, qtype });
            metrics_observe.noteAction(.reject);
            metrics_observe.noteRejectAction(packet.rcode.NXDOMAIN);
            return .{ .reject_rcode = packet.rcode.NXDOMAIN };
        },
    }
}

/// Filters reply records to exact QTYPE matches plus CNAME (or all supported types for ANY).
fn filterZoneRecordsStrict(records: []const resource_types.ZoneRecord, qtype: u16, allocator: std.mem.Allocator) ![]const resource_types.ZoneRecord {
    // Borrow the configuration when filtering would copy every record.
    for (records) |rec| {
        if (!recordMatchesReply(rec, qtype)) break;
    } else return records;
    var list = std.ArrayList(resource_types.ZoneRecord).empty;
    errdefer list.deinit(allocator);

    for (records) |rec| {
        if (recordMatchesReply(rec, qtype)) try list.append(allocator, rec);
    }

    return try list.toOwnedSlice(allocator);
}

fn recordMatchesReply(rec: resource_types.ZoneRecord, qtype: u16) bool {
    if (!rec.rtype.isReplySupported()) return false;
    return qtype == QueryType.ANY.toU16() or @backingInt(rec.rtype) == qtype or rec.rtype == .CNAME;
}
