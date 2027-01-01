// config/match_primitives.zig - primitive matcher parsing and cleanup.

const std = @import("std");
const types = @import("types.zig");
const common = @import("diagnostics.zig");
const IpPrefix = @import("../wire/ip_prefix.zig").IpPrefix;

const SCOPE = "config.parser";

pub fn freeAddrMatcher(allocator: std.mem.Allocator, matcher: *const types.AddrMatcher) void {
    if (matcher.addrs) |addrs| allocator.free(addrs);
    if (matcher.resource) |resource| allocator.free(resource);
}

pub fn freeDomainMatcher(allocator: std.mem.Allocator, matcher: *const types.DomainMatcher) void {
    inline for (.{ "full", "suffix", "prefix" }) |field| {
        if (@field(matcher.*, field)) |items| {
            for (items) |item| allocator.free(item);
            allocator.free(items);
        }
    }

    if (matcher.keyword) |items| allocator.free(items);

    if (matcher.regex) |items| allocator.free(items);
    if (matcher.resource) |items| allocator.free(items);
}

fn freeTextMatcher(allocator: std.mem.Allocator, matcher: *const types.TextMatcher) void {
    if (matcher.full) |items| allocator.free(items);
    if (matcher.keyword) |items| allocator.free(items);
    if (matcher.regex) |items| allocator.free(items);
}

fn freeRdataMatcher(allocator: std.mem.Allocator, matcher: *const types.RdataMatcher) void {
    if (matcher.addr) |addr| freeAddrMatcher(allocator, &addr);
    if (matcher.domain) |domain| freeDomainMatcher(allocator, &domain);
    if (matcher.text) |text| freeTextMatcher(allocator, &text);
}

pub fn freeRRMatch(allocator: std.mem.Allocator, rr_match: *const types.RRMatch) void {
    if (rr_match.type) |items| allocator.free(items);
    if (rr_match.name) |name| freeDomainMatcher(allocator, &name);
    if (rr_match.rdata) |rdata| freeRdataMatcher(allocator, &rdata);
}

pub fn freeRequestMatch(allocator: std.mem.Allocator, match: *const types.RequestMatch) void {
    switch (match.*) {
        .@"and", .@"or" => |conditions| {
            for (conditions) |condition| {
                freeRequestMatch(allocator, &condition);
            }
            allocator.free(conditions);
        },
        .not => |condition| {
            freeRequestMatch(allocator, condition);
            allocator.destroy(@constCast(condition));
        },
        .rcode, .listener, .qtype => |items| allocator.free(items),
        .qname => |matcher| freeDomainMatcher(allocator, &matcher),
        .source_addr => |matcher| freeAddrMatcher(allocator, &matcher),
        .time_range => |ranges| {
            for (ranges) |range| range.timezone.deinit();
            allocator.free(ranges);
        },
        else => {},
    }
}

pub fn freeResponseMatch(allocator: std.mem.Allocator, match: *const types.ResponseMatch) void {
    switch (match.*) {
        .@"and", .@"or" => |conditions| {
            for (conditions) |condition| {
                freeResponseMatch(allocator, &condition);
            }
            allocator.free(conditions);
        },
        .not => |condition| {
            freeResponseMatch(allocator, condition);
            allocator.destroy(@constCast(condition));
        },
        .rcode => |items| allocator.free(items),
        .answer, .authority, .additional => |rr_match| freeRRMatch(allocator, &rr_match),
        else => {},
    }
}

pub fn parseAddrMatcher(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.AddrMatcher {
    if (val == .array) {
        const addrs = try parseAddrPatterns(val, allocator, path);
        return types.AddrMatcher{ .addrs = addrs, .resource = null };
    }

    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "地址匹配器必须是数组或对象", .{});
            return error.InvalidAddrMatcherFormat;
        },
    };
    try common.requireOnlyKnownFields(SCOPE, obj, path, .{ "addrs", "resource" }, "地址匹配器");

    var matcher = types.AddrMatcher{};
    errdefer freeAddrMatcher(allocator, &matcher);

    if (obj.get("addrs")) |addrs_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "addrs", .{});
        matcher.addrs = try parseAddrPatterns(addrs_val, allocator, p);
    }

    if (obj.get("resource")) |resource_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "resource", .{});
        matcher.resource = try common.parseStringArray(SCOPE, resource_val, allocator, p);
    }

    if (obj.count() == 0) {
        common.reportLoadError(SCOPE, path, "地址匹配器必须至少包含 addrs 或 resource 中的一个字段", .{});
        return error.EmptyAddrMatcher;
    }

    return matcher;
}

fn parseAddrPatterns(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) ![]const IpPrefix {
    if (val != .array) {
        common.reportLoadError(SCOPE, path, "必须是数组", .{});
        return error.ExpectedArray;
    }
    if (val.array.items.len == 0) {
        common.reportLoadError(SCOPE, path, "IP/CIDR 列表不能为空", .{});
        return error.EmptyAddrMatcher;
    }

    const patterns = try allocator.alloc(IpPrefix, val.array.items.len);
    errdefer allocator.free(patterns);
    for (val.array.items, 0..) |item, index| {
        if (item != .string) {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatIndexPath(&pbuf, path, "[{d}]", .{index}), "必须是字符串", .{});
            return error.ExpectedString;
        }
        patterns[index] = IpPrefix.parse(item.string) catch {
            var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
            common.reportLoadError(SCOPE, common.formatIndexPath(&pbuf, path, "[{d}]", .{index}), "包含非法 IP/CIDR: {s}", .{item.string});
            return error.InvalidIpAddress;
        };
    }
    return patterns;
}

fn parseOptionalFlagField(obj: anytype, path: []const u8, comptime field_name: []const u8) !?bool {
    if (obj.get(field_name)) |flag_val| {
        return switch (flag_val) {
            .bool => |b| b,
            .null => null,
            else => {
                var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
                common.reportLoadError(SCOPE, common.formatPath(&pbuf, path, field_name, .{}), "必须是 true/false/null", .{});
                return error.InvalidFlagValue;
            },
        };
    }
    return null;
}

fn parseStringMatcherField(
    comptime MatcherType: type,
    matcher: *MatcherType,
    obj: anytype,
    allocator: std.mem.Allocator,
    path: []const u8,
    comptime field_name: []const u8,
) !void {
    if (obj.get(field_name)) |field_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const field_path = common.formatPath(&pbuf, path, field_name, .{});
        @field(matcher.*, field_name) = try common.parseStringArray(SCOPE, field_val, allocator, field_path);
    }
}

fn parseNames(value: std.json.Value, allocator: std.mem.Allocator, path: []const u8, suffix: bool) ![]const []const u8 {
    const dns_name = @import("../wire/dns/name.zig");
    const items = try common.parseStringArray(SCOPE, value, allocator, path);
    var owned: usize = 0;
    errdefer {
        for (items[0..owned]) |item| allocator.free(item);
        allocator.free(items);
    }
    for (items) |*slot| {
        const raw = slot.*;
        const marker: usize = @intFromBool(suffix and raw.len > 1 and raw[0] == '.');
        var buf: [dns_name.MAX_PRESENTATION_BYTES + 1]u8 = undefined;
        buf[0] = '.';
        const text = dns_name.canonicalInto(raw[marker..], buf[marker..]) catch |err| {
            common.reportLoadError(SCOPE, path, "第 {d} 个 DNS 名称无效 ({s})", .{ owned + 1, @errorName(err) });
            return err;
        };
        if (text.len == 0 and !std.mem.eql(u8, raw, ".")) return error.InvalidDomainName;
        slot.* = try allocator.dupe(u8, if (text.len == 0) "." else buf[0 .. marker + text.len]);
        owned += 1;
    }
    return items;
}

pub fn parseDomainMatcher(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.DomainMatcher {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "域名匹配器必须是对象", .{});
            return error.InvalidDomainMatcherFormat;
        },
    };
    const fields = .{ "full", "keyword", "suffix", "prefix", "regex", "resource" };
    try common.requireOnlyKnownFields(SCOPE, obj, path, fields, "域名匹配器");

    var matcher = types.DomainMatcher{};
    errdefer freeDomainMatcher(allocator, &matcher);

    inline for (fields) |field| {
        if (comptime std.mem.eql(u8, field, "full") or std.mem.eql(u8, field, "prefix") or std.mem.eql(u8, field, "suffix")) {
            if (obj.get(field)) |value| {
                var buf: [common.MAX_PATH_BUF]u8 = undefined;
                @field(matcher, field) = try parseNames(value, allocator, common.formatPath(&buf, path, field, .{}), std.mem.eql(u8, field, "suffix"));
            }
        } else try parseStringMatcherField(types.DomainMatcher, &matcher, obj, allocator, path, field);
    }

    if (obj.count() == 0) {
        common.reportLoadError(SCOPE, path, "域名匹配器必须至少包含 full/keyword/suffix/prefix/regex/resource 中的一个字段", .{});
        return error.EmptyDomainMatcher;
    }

    return matcher;
}

pub fn parseRequestFlags(val: std.json.Value, path: []const u8) !types.RequestFlags {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "flags 必须是对象", .{});
            return error.InvalidFlagsFormat;
        },
    };
    try common.requireOnlyKnownFields(SCOPE, obj, path, .{ "tc", "rd", "ad", "cd" }, "request.flags");

    var flags = types.RequestFlags{};
    flags.tc = try parseOptionalFlagField(obj, path, "tc");
    flags.rd = try parseOptionalFlagField(obj, path, "rd");
    flags.ad = try parseOptionalFlagField(obj, path, "ad");
    flags.cd = try parseOptionalFlagField(obj, path, "cd");
    if (flags.tc == null and flags.rd == null and flags.ad == null and flags.cd == null) {
        common.reportLoadError(SCOPE, path, "flags 至少需要一个 true/false 字段", .{});
        return error.EmptyFlagsMatch;
    }

    return flags;
}

pub fn parseResponseFlags(val: std.json.Value, path: []const u8) !types.ResponseFlags {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "flags 必须是对象", .{});
            return error.InvalidFlagsFormat;
        },
    };
    try common.requireOnlyKnownFields(SCOPE, obj, path, .{ "tc", "ra", "ad", "cd" }, "response.flags");

    var flags = types.ResponseFlags{};
    flags.tc = try parseOptionalFlagField(obj, path, "tc");
    flags.ra = try parseOptionalFlagField(obj, path, "ra");
    flags.ad = try parseOptionalFlagField(obj, path, "ad");
    flags.cd = try parseOptionalFlagField(obj, path, "cd");
    if (flags.tc == null and flags.ra == null and flags.ad == null and flags.cd == null) {
        common.reportLoadError(SCOPE, path, "flags 至少需要一个 true/false 字段", .{});
        return error.EmptyFlagsMatch;
    }

    return flags;
}

pub fn parseRRMatch(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.RRMatch {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "RR 匹配必须是对象", .{});
            return error.InvalidRRMatchFormat;
        },
    };
    try common.requireOnlyKnownFields(SCOPE, obj, path, .{ "type", "name", "rdata" }, "RR 匹配");

    var rr_match = types.RRMatch{};
    errdefer freeRRMatch(allocator, &rr_match);

    if (obj.get("type")) |type_val| {
        var pbuf_type: [common.MAX_PATH_BUF]u8 = undefined;
        const type_path = common.formatPath(&pbuf_type, path, "type", .{});
        rr_match.type = try common.parseStringArray(SCOPE, type_val, allocator, type_path);
    }

    if (obj.get("name")) |name_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "name", .{});
        rr_match.name = try parseDomainMatcher(name_val, allocator, p);
    }

    if (obj.get("rdata")) |rdata_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "rdata", .{});
        rr_match.rdata = try parseRdataMatcher(rdata_val, allocator, p);
    }

    if (obj.count() == 0) {
        common.reportLoadError(SCOPE, path, "RR 匹配至少需要 type/name/rdata 之一", .{});
        return error.InvalidRRMatchFormat;
    }

    return rr_match;
}

fn parseRdataMatcher(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.RdataMatcher {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "rdata 必须是对象", .{});
            return error.InvalidRdataMatcherFormat;
        },
    };
    try common.requireOnlyKnownFields(SCOPE, obj, path, .{ "addr", "domain", "text" }, "rdata");

    var matcher = types.RdataMatcher{};
    errdefer freeRdataMatcher(allocator, &matcher);

    if (obj.get("addr")) |addr_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "addr", .{});
        matcher.addr = try parseAddrMatcher(addr_val, allocator, p);
    }

    if (obj.get("domain")) |domain_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "domain", .{});
        matcher.domain = try parseDomainMatcher(domain_val, allocator, p);
    }

    if (obj.get("text")) |text_val| {
        var pbuf: [common.MAX_PATH_BUF]u8 = undefined;
        const p = common.formatPath(&pbuf, path, "text", .{});
        matcher.text = try parseTextMatcher(text_val, allocator, p);
    }

    if (obj.count() == 0) {
        common.reportLoadError(SCOPE, path, "rdata 必须至少包含 addr/domain/text 中的一个字段", .{});
        return error.EmptyRdataMatcher;
    }

    return matcher;
}

fn parseTextMatcher(val: std.json.Value, allocator: std.mem.Allocator, path: []const u8) !types.TextMatcher {
    const obj = switch (val) {
        .object => |o| o,
        else => {
            common.reportLoadError(SCOPE, path, "文本匹配器必须是对象", .{});
            return error.InvalidTextMatcherFormat;
        },
    };
    const fields = .{ "full", "keyword", "regex" };
    try common.requireOnlyKnownFields(SCOPE, obj, path, fields, "文本匹配器");

    var matcher = types.TextMatcher{};
    errdefer freeTextMatcher(allocator, &matcher);

    inline for (fields) |field| {
        try parseStringMatcherField(types.TextMatcher, &matcher, obj, allocator, path, field);
    }

    if (obj.count() == 0) {
        common.reportLoadError(SCOPE, path, "文本匹配器必须至少包含 full/keyword/regex 中的一个字段", .{});
        return error.EmptyTextMatcher;
    }

    return matcher;
}
