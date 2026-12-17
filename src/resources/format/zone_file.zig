// Parses the supported DNS zone-file resource record subset.
const std = @import("std");
const types = @import("../types.zig");
const logger = @import("../../observability/logger.zig");
const dns_name = @import("../../wire/dns/mod.zig").name;
const QueryType = @import("../../wire/dns/mod.zig").rr_types.QueryType;
const zone_file_rdata = @import("zone_file_rdata.zig");

const SCOPE = "resource.format.zone_file";
const MAX_CNAME_DEPTH: usize = 16;

/// Parses a DNS zone file into an indexed ResourceData snapshot.
pub fn parse(
    allocator: std.mem.Allocator,
    content: []const u8,
) !types.ResourceData {
    var parser = Parser.init(allocator);
    defer parser.deinit();

    try parser.parseContent(content);

    std.sort.pdq(types.ZoneRecord, parser.records.items, {}, struct {
        fn lessThan(_: void, a: types.ZoneRecord, b: types.ZoneRecord) bool {
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.lessThan);

    var index = std.StringHashMapUnmanaged(types.NameIndex){};
    errdefer index.deinit(allocator);

    var run_start: usize = 0;
    while (run_start < parser.records.items.len) {
        const name = parser.records.items[run_start].name;
        var run_end = run_start + 1;
        while (run_end < parser.records.items.len and std.mem.eql(u8, parser.records.items[run_end].name, name)) : (run_end += 1) {}

        try index.put(allocator, name, .{
            .start = run_start,
            .len = run_end - run_start,
        });
        run_start = run_end;
    }

    const records = try parser.records.toOwnedSlice(allocator);
    parser.records = .empty;
    errdefer {
        freeZoneRecords(allocator, records);
        allocator.free(records);
    }

    const origin = try allocator.dupe(u8, parser.origin);
    errdefer allocator.free(origin);

    return types.ResourceData{
        .zone_file = .{
            .records = records,
            .index = index,
            .origin = origin,
            .default_ttl = parser.default_ttl,
            .allocator = allocator,
        },
    };
}

/// 域名匹配（用于规则系统）
pub fn match(
    data: *const types.ResourceData,
    query_domain: []const u8,
) !bool {
    if (data.* != .zone_file) return false;

    const zone_data = data.zone_file;

    var normalized_buf: [255]u8 = undefined;
    const normalized = try dns_name.normalizeAbsoluteInto(query_domain, &normalized_buf);

    return zone_data.index.contains(normalized);
}

/// 查询域名记录
/// 调用方释放外层切片；记录字符串借用快照，使用期间须保持资源读锁。
pub fn lookup(
    data: *const types.ResourceData,
    query_name: []const u8,
    qtype: u16,
    allocator: std.mem.Allocator,
) !?[]types.ZoneRecord {
    if (data.* != .zone_file) return null;

    const zone_data = data.zone_file;

    var matches = std.ArrayList(types.ZoneRecord).empty;
    errdefer matches.deinit(allocator);

    var names: [MAX_CNAME_DEPTH + 1][255]u8 = undefined;
    var name_lengths: [MAX_CNAME_DEPTH + 1]usize = undefined;
    var current_name = try dns_name.normalizeAbsoluteInto(query_name, &names[0]);
    name_lengths[0] = current_name.len;
    var depth: usize = 0;

    while (depth < MAX_CNAME_DEPTH) : (depth += 1) {
        for (names[0..depth], name_lengths[0..depth]) |*visited, visited_len| {
            if (std.mem.eql(u8, current_name, visited[0..visited_len])) return finishLookup(&matches, allocator);
        }

        var found_cname = false;
        var cname_target: ?[]const u8 = null;
        const follow_cname = qtype != QueryType.ANY.toU16() and qtype != QueryType.CNAME.toU16();

        const range = zone_data.index.get(current_name) orelse break;
        const end = range.start + range.len;

        for (zone_data.records[range.start..end]) |record| {
            // 域名匹配
            // 类型匹配：
            // - qtype = 255 表示 ANY，返回所有类型
            // - 具体类型查询也返回并跟随 CNAME
            // - 其他类型必须精确匹配
            const is_cname = @backingInt(record.rtype) == QueryType.CNAME.toU16();
            const exact_match = @backingInt(record.rtype) == qtype;

            const type_matches = qtype == QueryType.ANY.toU16() or exact_match or (follow_cname and is_cname);

            if (!type_matches) continue;

            try matches.append(allocator, record);

            if (is_cname and follow_cname and record.rdata == .CNAME) {
                found_cname = true;
                cname_target = record.rdata.CNAME;
            }
        }

        // 如果找到 CNAME，继续查找 CNAME 目标
        if (found_cname and cname_target != null) {
            current_name = try dns_name.normalizeAbsoluteInto(cname_target.?, &names[depth + 1]);
            name_lengths[depth + 1] = current_name.len;
        } else {
            break;
        }
    }

    return finishLookup(&matches, allocator);
}

fn finishLookup(matches: *std.ArrayList(types.ZoneRecord), allocator: std.mem.Allocator) !?[]types.ZoneRecord {
    if (matches.items.len == 0) return null;
    return try matches.toOwnedSlice(allocator);
}

/// Parser 结构体（内部使用）
const Parser = struct {
    allocator: std.mem.Allocator,
    records: std.ArrayList(types.ZoneRecord),
    origin: []const u8,
    origin_owned: ?[]u8,
    default_ttl: u32,
    last_owner: ?[]const u8, // 上一条记录的域名（用于空白域名）

    fn init(allocator: std.mem.Allocator) Parser {
        return .{
            .allocator = allocator,
            .records = std.ArrayList(types.ZoneRecord).empty,
            .origin = ".",
            .origin_owned = null,
            .default_ttl = 3600,
            .last_owner = null,
        };
    }

    fn deinit(self: *Parser) void {
        // 清理临时数据
        freeZoneRecords(self.allocator, self.records.items);
        self.records.deinit(self.allocator);
        if (self.last_owner) |owner| {
            self.allocator.free(owner);
        }
        if (self.origin_owned) |origin| self.allocator.free(origin);
    }

    fn parseContent(self: *Parser, content: []const u8) !void {
        var line_iter = std.mem.splitScalar(u8, content, '\n');
        var line_num: usize = 0;
        var logical_line = std.ArrayList(u8).empty;
        defer logical_line.deinit(self.allocator);
        var paren_depth: usize = 0;
        var in_quotes = false;
        var logical_owner_omitted = false;
        var logical_line_num: usize = 0;

        while (line_iter.next()) |line_raw| {
            line_num += 1;
            const trimmed_cr = if (line_raw.len > 0 and line_raw[line_raw.len - 1] == '\r')
                line_raw[0 .. line_raw.len - 1]
            else
                line_raw;

            if (paren_depth == 0) {
                if (trimmed_cr.len == 0) continue;
                const owner_omitted = std.ascii.isWhitespace(trimmed_cr[0]);
                const trimmed = std.mem.trimStart(u8, trimmed_cr, &std.ascii.whitespace);
                if (trimmed.len == 0 or trimmed[0] == ';') continue;
                logical_line.clearRetainingCapacity();
                logical_owner_omitted = owner_omitted;
                logical_line_num = line_num;
                in_quotes = false;
                try appendZonePhysicalLine(self.allocator, &logical_line, trimmed, &paren_depth, &in_quotes);
            } else {
                try logical_line.append(self.allocator, if (in_quotes) '\n' else ' ');
                try appendZonePhysicalLine(self.allocator, &logical_line, trimmed_cr, &paren_depth, &in_quotes);
            }

            if (paren_depth == 0) {
                const line_slice = trimUnescapedTrailingWhitespace(std.mem.trimStart(u8, logical_line.items, &std.ascii.whitespace));
                if (line_slice.len > 0) {
                    try self.parseLine(line_slice, logical_owner_omitted, logical_line_num);
                }
                logical_line.clearRetainingCapacity();
            }
        }

        if (paren_depth != 0) return error.UnterminatedRecord;

        logger.info(SCOPE, "Parsed zone file: records={d}", .{self.records.items.len});
    }

    fn trimUnescapedTrailingWhitespace(slice: []const u8) []const u8 {
        var end = slice.len;
        while (end > 0 and std.ascii.isWhitespace(slice[end - 1])) {
            var backslashes: usize = 0;
            var j = end - 1;
            while (j > 0 and slice[j - 1] == '\\') : (j -= 1) {
                backslashes += 1;
            }
            if ((backslashes & 1) == 1) break;
            end -= 1;
        }
        return slice[0..end];
    }

    fn appendZonePhysicalLine(
        allocator: std.mem.Allocator,
        out: *std.ArrayList(u8),
        line: []const u8,
        paren_depth: *usize,
        in_quotes: *bool,
    ) !void {
        var escaped = false;
        for (line) |ch| {
            if (escaped) {
                try out.append(allocator, ch);
                escaped = false;
                continue;
            }
            if (ch == '\\') {
                try out.append(allocator, ch);
                escaped = true;
                continue;
            }
            if (ch == '"') {
                in_quotes.* = !in_quotes.*;
                try out.append(allocator, ch);
                continue;
            }
            if (!in_quotes.*) {
                if (ch == ';') break;
                if (ch == '(') {
                    paren_depth.* += 1;
                    try out.append(allocator, ' ');
                    continue;
                }
                if (ch == ')') {
                    if (paren_depth.* == 0) return error.InvalidRecord;
                    paren_depth.* -= 1;
                    try out.append(allocator, ' ');
                    continue;
                }
            }
            try out.append(allocator, ch);
        }
    }

    fn parseLine(self: *Parser, line: []const u8, owner_omitted: bool, line_num: usize) !void {
        // 处理指令
        if (line.len > 0 and line[0] == '$') {
            try self.parseDirective(line, line_num);
            return;
        }

        // 处理资源记录
        try self.parseResourceRecord(line, owner_omitted, line_num);
    }

    fn parseDirective(self: *Parser, line: []const u8, line_num: usize) !void {
        var parts = std.mem.tokenizeAny(u8, line, &std.ascii.whitespace);
        const directive = parts.next() orelse return;

        const value = parts.next() orelse {
            logger.err(SCOPE, "第 {d} 行：{s} 缺少参数", .{ line_num, directive });
            return error.InvalidDirective;
        };
        if (parts.next() != null) {
            logger.err(SCOPE, "第 {d} 行：{s} 存在多余参数", .{ line_num, directive });
            return error.InvalidDirective;
        }

        if (std.ascii.eqlIgnoreCase(directive, "$ORIGIN")) {
            const normalized_origin = dns_name.normalizeWithOriginAlloc(self.allocator, value, self.origin) catch |err| {
                if (err == error.OutOfMemory) return err;
                logger.err(SCOPE, "第 {d} 行：$ORIGIN 值无效 '{s}'：{}", .{ line_num, value, err });
                return error.InvalidDirective;
            };
            if (self.origin_owned) |old_origin| self.allocator.free(old_origin);
            self.origin_owned = normalized_origin;
            self.origin = normalized_origin;
            logger.debug(SCOPE, "设置 $ORIGIN = {s}", .{self.origin});
        } else if (std.ascii.eqlIgnoreCase(directive, "$TTL")) {
            self.default_ttl = std.fmt.parseInt(u32, value, 10) catch |err| {
                logger.err(SCOPE, "第 {d} 行：$TTL 值无效 '{s}'：{}", .{ line_num, value, err });
                return error.InvalidDirective;
            };
            logger.debug(SCOPE, "设置 $TTL = {d}", .{self.default_ttl});
        } else {
            logger.err(SCOPE, "第 {d} 行：不支持的指令 {s}", .{ line_num, directive });
            return error.InvalidDirective;
        }
    }

    fn parseResourceRecord(self: *Parser, line: []const u8, owner_omitted: bool, line_num: usize) !void {
        // 解析格式：[name] [ttl] [class] type rdata
        // 简化实现，支持：name IN type rdata 或 name type rdata
        var parts = std.mem.tokenizeAny(u8, line, &std.ascii.whitespace);

        // 1. 域名（可能为空，使用 last_owner）
        const first_token = parts.next() orelse return;
        var owner: []const u8 = undefined;
        var next_token: ?[]const u8 = null;

        if (owner_omitted) {
            if (self.last_owner) |lo| {
                owner = lo;
            } else {
                logger.err(SCOPE, "第 {d} 行：省略 owner 但没有前一条记录", .{line_num});
                return error.InvalidRecord;
            }
            next_token = first_token;
        } else {
            owner = first_token;
            next_token = parts.next();
        }

        // 2. Parse optional TTL and CLASS (at most once each)
        var rtype_str: []const u8 = undefined;
        var current_ttl = self.default_ttl;
        var seen_ttl = false;
        var seen_class = false;

        while (next_token) |token| {
            if (std.ascii.isDigit(token[0])) {
                if (seen_ttl) {
                    logger.err(SCOPE, "Line {d}: duplicate TTL '{s}'", .{ line_num, token });
                    return error.InvalidRecord;
                }
                current_ttl = std.fmt.parseInt(u32, token, 10) catch {
                    logger.err(SCOPE, "Line {d}: invalid TTL '{s}'", .{ line_num, token });
                    return error.InvalidRecord;
                };
                seen_ttl = true;
                next_token = parts.next();
            } else if (std.ascii.eqlIgnoreCase(token, "IN")) {
                if (seen_class) {
                    logger.err(SCOPE, "Line {d}: duplicate CLASS '{s}'", .{ line_num, token });
                    return error.InvalidRecord;
                }
                seen_class = true;
                next_token = parts.next();
            } else {
                rtype_str = token;
                break;
            }
        } else {
            logger.err(SCOPE, "Line {d}: missing record type", .{line_num});
            return error.InvalidRecord;
        }

        // 4. 记录类型
        const rtype = types.ZoneRecordType.fromString(rtype_str) orelse {
            logger.err(SCOPE, "第 {d} 行：不支持的记录类型 {s}", .{ line_num, rtype_str });
            return error.UnsupportedRecordType;
        };

        // 5. RDATA（根据类型解析）
        const rdata = self.parseRdata(rtype, &parts, line_num) catch |err| {
            logger.err(SCOPE, "第 {d} 行：解析 RDATA 失败：{}", .{ line_num, err });
            return err;
        };
        var rdata_owned = true;
        errdefer if (rdata_owned) rdata.deinitOwned(self.allocator);
        while (parts.next()) |token| {
            if (std.mem.trim(u8, token, "()").len != 0) {
                logger.err(SCOPE, "第 {d} 行：RDATA 后存在多余字段 '{s}'", .{ line_num, token });
                return error.InvalidRdata;
            }
        }

        // 6. 标准化域名
        const normalized_name = try dns_name.normalizeWithOriginAlloc(self.allocator, owner, self.origin);
        var name_owned = true;
        errdefer if (name_owned) self.allocator.free(normalized_name);

        // 7. 添加记录
        try self.records.append(self.allocator, .{
            .name = normalized_name,
            .rtype = rtype,
            .ttl = current_ttl,
            .rdata = rdata,
        });
        rdata_owned = false;
        name_owned = false;

        // 8. 更新 last_owner
        const new_last_owner = try self.allocator.dupe(u8, normalized_name);
        if (self.last_owner) |old_owner| self.allocator.free(old_owner);
        self.last_owner = new_last_owner;
    }

    fn parseRdata(
        self: *Parser,
        rtype: types.ZoneRecordType,
        parts: *std.mem.TokenIterator(u8, .any),
        line_num: usize,
    ) !types.ZoneRecordData {
        return zone_file_rdata.parse(self.allocator, self.origin, rtype, parts, line_num);
    }
};

fn freeZoneRecords(allocator: std.mem.Allocator, records: []types.ZoneRecord) void {
    for (records) |record| {
        record.deinitOwned(allocator);
    }
}
