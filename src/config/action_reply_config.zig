// config/action_reply_config.zig - reply action and RR config parsing

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");
const platform = @import("../platform/mod.zig");
const response_record = @import("../wire/dns/response_record.zig");
const dns_name = @import("../wire/dns/mod.zig").name;

const SCOPE = "config.parser";
const ZoneRecordType = response_record.ResponseRecordType;
const ZoneRecordData = response_record.ResponseRecordData;
const ZoneRecord = response_record.ResponseRecord;

fn freeReplyRecordData(allocator: std.mem.Allocator, rdata: *const ZoneRecordData) void {
    switch (rdata.*) {
        .CNAME => |target| allocator.free(target),
        .NS => |ns| allocator.free(ns),
        .PTR => |ptr| allocator.free(ptr),
        .MX => |mx| allocator.free(mx.exchange),
        .SOA => |soa| {
            allocator.free(soa.mname);
            allocator.free(soa.rname);
        },
        .SRV => |srv| allocator.free(srv.target),
        else => {},
    }
}

fn freeReplyRecord(allocator: std.mem.Allocator, record: *const ZoneRecord) void {
    allocator.free(record.name);
    freeReplyRecordData(allocator, &record.rdata);
}

pub fn freeReplyRecordArray(allocator: std.mem.Allocator, records: []const ZoneRecord) void {
    for (records) |record| {
        freeReplyRecord(allocator, &record);
    }
    allocator.free(records);
}

pub fn freeReplyAction(allocator: std.mem.Allocator, reply: *const types.ReplyAction) void {
    if (reply.answer) |records| freeReplyRecordArray(allocator, records);
    if (reply.authority) |records| freeReplyRecordArray(allocator, records);
    if (reply.additional) |records| freeReplyRecordArray(allocator, records);
}

pub fn parseReplyAction(rep: std.json.Value, allocator: std.mem.Allocator, action_path: []const u8) !types.ReplyAction {
    if (rep != .object) {
        common.reportLoadError(SCOPE, action_path, "reply 必须是对象", .{});
        return error.InvalidReplyActionFormat;
    }

    var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
    const reply_path = common.formatPath(&pbuf, action_path, "reply", .{});
    const obj = rep.object;
    try common.requireOnlyKnownFields(SCOPE, obj, reply_path, .{ "rcode", "resource", "answer", "authority", "additional", "ttl", "flags" }, "reply");

    const rcode_val = obj.get("rcode") orelse {
        common.reportLoadError(SCOPE, reply_path, "reply 必须指定 rcode 字段", .{});
        return error.MissingReplyRcode;
    };
    if (rcode_val != .string) {
        var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf2, reply_path, "rcode", .{}), "必须是字符串", .{});
        return error.InvalidReplyRcodeType;
    }
    const rcode = rcode_val.string;

    const resource: ?[]const u8 = if (obj.get("resource")) |res_val| blk: {
        if (res_val != .string) {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf2, reply_path, "resource", .{}), "必须是字符串", .{});
            return error.InvalidReplyResourceType;
        }
        break :blk res_val.string;
    } else null;

    const ttl: ?u32 = if (obj.get("ttl")) |ttl_val| blk: {
        if (ttl_val != .integer) {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf2, reply_path, "ttl", .{}), "必须是整数", .{});
            return error.InvalidReplyTtlType;
        }
        const n = ttl_val.integer;
        if (n < 0 or n > std.math.maxInt(u32)) {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf2, reply_path, "ttl", .{}), "超出范围", .{});
            return error.InvalidReplyTtlValue;
        }
        break :blk @intCast(n);
    } else null;

    const flags = try parseReplyFlags(obj, reply_path);

    if (resource != null and !isNoErrorRcodeString(rcode)) {
        common.reportLoadError(SCOPE, reply_path, "reply 使用 resource 时，rcode 必须是 NOERROR（或 0/NODATA）", .{});
        return error.ReplyResourceRequiresNoError;
    }

    var pbuf_answer: [common.MAX_PATH_BUF]u8 = undefined;
    var pbuf_authority: [common.MAX_PATH_BUF]u8 = undefined;
    var pbuf_additional: [common.MAX_PATH_BUF]u8 = undefined;
    const answer = if (obj.get("answer")) |v| try parseReplyRecordArray(v, allocator, common.formatPath(&pbuf_answer, reply_path, "answer", .{}), ttl) else null;
    errdefer if (answer) |records| freeReplyRecordArray(allocator, records);
    const authority = if (obj.get("authority")) |v| try parseReplyRecordArray(v, allocator, common.formatPath(&pbuf_authority, reply_path, "authority", .{}), ttl) else null;
    errdefer if (authority) |records| freeReplyRecordArray(allocator, records);
    const additional = if (obj.get("additional")) |v| try parseReplyRecordArray(v, allocator, common.formatPath(&pbuf_additional, reply_path, "additional", .{}), ttl) else null;
    errdefer if (additional) |records| freeReplyRecordArray(allocator, records);

    if (resource != null and (answer != null or authority != null or additional != null)) {
        common.reportLoadError(SCOPE, reply_path, "reply 不能同时指定 resource 与 answer/authority/additional", .{});
        return error.ReplyResourceConflictsWithSections;
    }

    return .{
        .rcode = rcode,
        .resource = resource,
        .answer = answer,
        .authority = authority,
        .additional = additional,
        .ttl = ttl,
        .flags = flags,
    };
}

fn parseReplyFlags(obj: std.json.ObjectMap, reply_path: []const u8) !?types.ReplyFlags {
    return if (obj.get("flags")) |flags_val| blk: {
        if (flags_val != .object) {
            var pbuf2: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf2, reply_path, "flags", .{}), "必须是对象", .{});
            return error.InvalidReplyFlagsType;
        }
        var flags_path_buf: [common.MAX_PATH_BUF]u8 = undefined;
        const flags_path = common.formatPath(&flags_path_buf, reply_path, "flags", .{});
        try common.requireOnlyKnownFields(SCOPE, flags_val.object, flags_path, .{ "aa", "ra", "ad", "cd" }, "reply.flags");
        if (flags_val.object.count() == 0) {
            common.reportLoadError(SCOPE, flags_path, "reply.flags 至少需要 aa/ra/ad/cd 之一", .{});
            return error.InvalidReplyFlagValue;
        }
        var f: types.ReplyFlags = .{};
        if (flags_val.object.get("aa")) |v| f.aa = try parseFlag(v, reply_path, "flags.aa");
        if (flags_val.object.get("ra")) |v| f.ra = try parseFlag(v, reply_path, "flags.ra");
        if (flags_val.object.get("ad")) |v| f.ad = try parseFlag(v, reply_path, "flags.ad");
        if (flags_val.object.get("cd")) |v| f.cd = try parseFlag(v, reply_path, "flags.cd");
        break :blk f;
    } else null;
}

fn parseFlag(val: std.json.Value, reply_path: []const u8, comptime field: []const u8) !bool {
    if (val != .bool) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, reply_path, field, .{}), "必须是布尔值", .{});
        return error.InvalidReplyFlagValue;
    }
    return val.bool;
}

fn isNoErrorRcodeString(rcode: []const u8) bool {
    const trimmed = std.mem.trim(u8, rcode, " \t\r\n");
    if (std.ascii.eqlIgnoreCase(trimmed, "NOERROR")) return true;
    if (std.ascii.eqlIgnoreCase(trimmed, "NODATA")) return true;
    if (std.mem.eql(u8, trimmed, "0")) return true;
    return false;
}

fn parseReplyRecordArray(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8, default_ttl: ?u32) ![]const ZoneRecord {
    if (val != .array) {
        common.reportLoadError(SCOPE, path, "必须是数组", .{});
        return error.InvalidReplySectionType;
    }

    const arr = val.array;
    var out = try allocator.alloc(ZoneRecord, arr.items.len);
    var parsed_count: usize = 0;
    errdefer {
        var i: usize = 0;
        while (i < parsed_count) : (i += 1) {
            freeReplyRecord(allocator, &out[i]);
        }
        allocator.free(out);
    }
    for (arr.items, 0..) |item, i| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const item_path = common.formatIndexPath(&pbuf, path, "[{d}]", .{i});
        out[i] = try parseReplyRecord(item, allocator, item_path, default_ttl);
        parsed_count = i + 1;
    }
    return out;
}

fn parseReplyRecord(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8, default_ttl: ?u32) !ZoneRecord {
    if (val != .object) {
        common.reportLoadError(SCOPE, path, "RR 必须是对象", .{});
        return error.InvalidReplyRecordType;
    }
    const obj = val.object;
    try common.requireOnlyKnownFields(SCOPE, obj, path, .{ "name", "type", "ttl", "data" }, "reply RR");

    const name_norm = if (obj.get("name")) |name_val| blk: {
        if (name_val != .string) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "name", .{}), "必须是字符串", .{});
            return error.InvalidReplyRecordNameType;
        }
        break :blk try normalizeAbsoluteDomain(allocator, name_val.string);
    } else try allocator.dupe(u8, "");
    errdefer allocator.free(name_norm);

    const type_val = obj.get("type") orelse {
        common.reportLoadError(SCOPE, path, "RR 必须指定 type 字段", .{});
        return error.MissingReplyRecordRtype;
    };
    if (type_val != .string) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "type", .{}), "必须是字符串", .{});
        return error.InvalidReplyRecordRtypeType;
    }
    const rtype = parseReplyRecordType(type_val.string) orelse {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "type", .{}), "不支持的 RR 类型（当前仅支持 A/AAAA/CNAME/NS/PTR/TXT/MX/SOA/SRV）", .{});
        return error.UnsupportedReplyRecordType;
    };

    const ttl: u32 = if (obj.get("ttl")) |ttl_val| blk: {
        if (ttl_val != .integer) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "ttl", .{}), "必须是整数", .{});
            return error.InvalidReplyRecordTtlType;
        }
        const n = ttl_val.integer;
        if (n < 0 or n > std.math.maxInt(u32)) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "ttl", .{}), "超出范围", .{});
            return error.InvalidReplyRecordTtlValue;
        }
        break :blk @intCast(n);
    } else (default_ttl orelse 300);

    const data_val = obj.get("data") orelse {
        common.reportLoadError(SCOPE, path, "RR 必须指定 data 字段", .{});
        return error.MissingReplyRecordData;
    };

    const rdata = try parseReplyRecordData(rtype, data_val, allocator, path);
    return .{ .name = name_norm, .rtype = rtype, .ttl = ttl, .rdata = rdata };
}

fn parseReplyRecordData(rtype: ZoneRecordType, data_val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !ZoneRecordData {
    const dns_resolve = platform.compat.dns_resolve;
    const compat_socket = platform.compat.socket;

    return switch (rtype) {
        .A => blk: {
            if (data_val != .string) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "data", .{}), "A 记录 data 必须是字符串 IP", .{});
                return error.InvalidReplyRecordDataType;
            }
            const addr = dns_resolve.parseIpLiteral(data_val.string, 0) catch {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "data", .{}), "无效的 IPv4 地址", .{});
                return error.InvalidReplyRecordDataValue;
            };
            if (addr.family() != compat_socket.AF.INET) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "data", .{}), "A 记录必须是 IPv4", .{});
                return error.InvalidReplyRecordDataValue;
            }
            const ip = addr.getIpBytes() catch return error.InvalidReplyRecordDataValue;
            break :blk .{ .A = switch (ip) {
                .ip4 => |bytes| bytes,
                else => return error.InvalidReplyRecordDataValue,
            } };
        },
        .AAAA => blk: {
            if (data_val != .string) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "data", .{}), "AAAA 记录 data 必须是字符串 IP", .{});
                return error.InvalidReplyRecordDataType;
            }
            const addr = dns_resolve.parseIpLiteral(data_val.string, 0) catch {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "data", .{}), "无效的 IPv6 地址", .{});
                return error.InvalidReplyRecordDataValue;
            };
            if (addr.family() != compat_socket.AF.INET6) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "data", .{}), "AAAA 记录必须是 IPv6", .{});
                return error.InvalidReplyRecordDataValue;
            }
            const ip = addr.getIpBytes() catch return error.InvalidReplyRecordDataValue;
            break :blk .{ .AAAA = switch (ip) {
                .ip6 => |bytes| bytes,
                else => return error.InvalidReplyRecordDataValue,
            } };
        },
        .CNAME => try parseDomainRdata(data_val, allocator, path, "CNAME"),
        .NS => try parseDomainRdata(data_val, allocator, path, "NS"),
        .PTR => try parseDomainRdata(data_val, allocator, path, "PTR"),
        .TXT => blk: {
            if (data_val != .string) {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "data", .{}), "TXT 记录 data 必须是字符串", .{});
                return error.InvalidReplyRecordDataType;
            }
            break :blk .{ .TXT = data_val.string };
        },
        .MX => try parseMxRdata(data_val, allocator, path),
        .SOA => try parseSoaRdata(data_val, allocator, path),
        .SRV => try parseSrvRdata(data_val, allocator, path),
        else => error.UnsupportedReplyRecordType,
    };
}

fn parseDomainRdata(data_val: std.json.Value, allocator: std.mem.Allocator, path: []const u8, comptime label: []const u8) !ZoneRecordData {
    if (data_val != .string) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "data", .{}), label ++ " 记录 data 必须是字符串域名", .{});
        return error.InvalidReplyRecordDataType;
    }
    const target = try normalizeAbsoluteDomain(allocator, data_val.string);
    if (std.mem.eql(u8, label, "CNAME")) return .{ .CNAME = target };
    if (std.mem.eql(u8, label, "NS")) return .{ .NS = target };
    return .{ .PTR = target };
}

fn parseMxRdata(data_val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !ZoneRecordData {
    if (data_val != .object) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "data", .{}), "MX 记录 data 必须是对象", .{});
        return error.InvalidReplyRecordDataType;
    }
    var data_path_buf: [common.MAX_PATH_BUF]u8 = undefined;
    try common.requireOnlyKnownFields(SCOPE, data_val.object, common.formatPath(&data_path_buf, path, "data", .{}), .{ "priority", "exchange" }, "MX.data");
    const pri_val = data_val.object.get("priority") orelse {
        common.reportLoadError(SCOPE, path, "MX 记录 data 缺少 priority", .{});
        return error.InvalidReplyRecordDataValue;
    };
    const ex_val = data_val.object.get("exchange") orelse {
        common.reportLoadError(SCOPE, path, "MX 记录 data 缺少 exchange", .{});
        return error.InvalidReplyRecordDataValue;
    };
    if (pri_val != .integer or ex_val != .string) {
        common.reportLoadError(SCOPE, path, "MX 记录 priority 必须是整数且 exchange 必须是字符串", .{});
        return error.InvalidReplyRecordDataType;
    }
    const pri_i = pri_val.integer;
    if (pri_i < 0 or pri_i > std.math.maxInt(u16)) {
        common.reportLoadError(SCOPE, path, "MX 记录 priority 必须在 u16 范围内", .{});
        return error.InvalidReplyRecordDataValue;
    }
    const exchange = try normalizeAbsoluteDomain(allocator, ex_val.string);
    return .{ .MX = .{ .priority = @intCast(pri_i), .exchange = exchange } };
}

fn parseSoaRdata(data_val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !ZoneRecordData {
    if (data_val != .object) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "data", .{}), "SOA 记录 data 必须是对象", .{});
        return error.InvalidReplyRecordDataType;
    }
    var data_path_buf: [common.MAX_PATH_BUF]u8 = undefined;
    try common.requireOnlyKnownFields(SCOPE, data_val.object, common.formatPath(&data_path_buf, path, "data", .{}), .{ "mname", "rname", "serial", "refresh", "retry", "expire", "minimum" }, "SOA.data");
    const mname_val = data_val.object.get("mname") orelse {
        common.reportLoadError(SCOPE, path, "SOA 记录 data 缺少 mname", .{});
        return error.InvalidReplyRecordDataValue;
    };
    const rname_val = data_val.object.get("rname") orelse {
        common.reportLoadError(SCOPE, path, "SOA 记录 data 缺少 rname", .{});
        return error.InvalidReplyRecordDataValue;
    };
    if (mname_val != .string or rname_val != .string) {
        common.reportLoadError(SCOPE, path, "SOA 记录 mname 与 rname 必须是字符串", .{});
        return error.InvalidReplyRecordDataType;
    }

    const mname = try normalizeAbsoluteDomain(allocator, mname_val.string);
    errdefer allocator.free(mname);
    const rname = try normalizeAbsoluteDomain(allocator, rname_val.string);
    errdefer allocator.free(rname);

    return .{ .SOA = .{
        .mname = mname,
        .rname = rname,
        .serial = try parseU32Field(data_val.object, path, "serial"),
        .refresh = try parseU32Field(data_val.object, path, "refresh"),
        .retry = try parseU32Field(data_val.object, path, "retry"),
        .expire = try parseU32Field(data_val.object, path, "expire"),
        .minimum = try parseU32Field(data_val.object, path, "minimum"),
    } };
}

fn parseSrvRdata(data_val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !ZoneRecordData {
    if (data_val != .object) {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, "data", .{}), "SRV 记录 data 必须是对象", .{});
        return error.InvalidReplyRecordDataType;
    }
    var data_path_buf: [common.MAX_PATH_BUF]u8 = undefined;
    try common.requireOnlyKnownFields(SCOPE, data_val.object, common.formatPath(&data_path_buf, path, "data", .{}), .{ "priority", "weight", "port", "target" }, "SRV.data");
    const target_val = data_val.object.get("target") orelse {
        common.reportLoadError(SCOPE, path, "SRV 记录 data 缺少 target", .{});
        return error.InvalidReplyRecordDataValue;
    };
    if (target_val != .string) {
        common.reportLoadError(SCOPE, path, "SRV 记录 target 必须是字符串", .{});
        return error.InvalidReplyRecordDataType;
    }

    const priority = try parseU16Field(data_val.object, path, "priority");
    const weight = try parseU16Field(data_val.object, path, "weight");
    const port = try parseU16Field(data_val.object, path, "port");
    const target = try normalizeAbsoluteDomain(allocator, target_val.string);
    return .{ .SRV = .{
        .priority = priority,
        .weight = weight,
        .port = port,
        .target = target,
    } };
}

fn parseU32Field(obj: std.json.ObjectMap, path: []const u8, field: []const u8) !u32 {
    const value = obj.get(field) orelse {
        common.reportLoadError(SCOPE, path, "记录 data 缺少字段 {s}", .{field});
        return error.InvalidReplyRecordDataValue;
    };
    if (value != .integer) {
        common.reportLoadError(SCOPE, path, "记录 data.{s} 必须是整数", .{field});
        return error.InvalidReplyRecordDataType;
    }
    if (value.integer < 0 or value.integer > std.math.maxInt(u32)) {
        common.reportLoadError(SCOPE, path, "记录 data.{s} 超出 u32 范围", .{field});
        return error.InvalidReplyRecordDataValue;
    }
    return @intCast(value.integer);
}

fn parseU16Field(obj: std.json.ObjectMap, path: []const u8, field: []const u8) !u16 {
    const value = obj.get(field) orelse {
        common.reportLoadError(SCOPE, path, "记录 data 缺少字段 {s}", .{field});
        return error.InvalidReplyRecordDataValue;
    };
    if (value != .integer) {
        common.reportLoadError(SCOPE, path, "记录 data.{s} 必须是整数", .{field});
        return error.InvalidReplyRecordDataType;
    }
    if (value.integer < 0 or value.integer > std.math.maxInt(u16)) {
        common.reportLoadError(SCOPE, path, "记录 data.{s} 超出 u16 范围", .{field});
        return error.InvalidReplyRecordDataValue;
    }
    return @intCast(value.integer);
}

fn parseReplyRecordType(str: []const u8) ?ZoneRecordType {
    return ZoneRecordType.fromString(str);
}

fn normalizeAbsoluteDomain(allocator: std.mem.Allocator, name: []const u8) ![]const u8 {
    return dns_name.normalizeAbsoluteAlloc(allocator, name);
}
