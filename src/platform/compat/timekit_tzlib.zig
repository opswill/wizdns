// src/platform/compat/timekit_tzlib.zig - tz 数据解析与本地时间换算辅助

const std = @import("std");

pub const tzlib = struct {
    const Seconds = i64;
    const Days = i64;

    const s_per_min = std.time.s_per_min;
    const s_per_hour = std.time.s_per_hour;
    const s_per_day = std.time.s_per_day;
    const days_per_era = 365 * 400 + 97;

    pub const AdjustedTime = struct {
        designation: []const u8,
        timestamp: Seconds,
        is_dst: bool,
    };

    pub const Posix = struct {
        std: []const u8,
        std_offset: Seconds,
        dst: ?[]const u8 = null,
        dst_offset: ?Seconds = null,
        start: ?DSTSpec = null,
        end: ?DSTSpec = null,

        const DSTSpec = union(enum) {
            julian: struct { day: u9, time: Seconds = 7200 },
            julian_leap: struct { day: u9, time: Seconds = 7200 },
            mwd: struct { month: Month, week: u6, day: Weekday, time: Seconds = 7200 },

            fn transitionTime(self: DSTSpec, year: i32, offset: Seconds) Seconds {
                const first_day = daysFromCivil(.{ .year = year, .month = .jan, .day = 1 });
                return switch (self) {
                    .julian => |rule| (first_day + rule.day - 1 +
                        @as(i64, if (isLeapYearI32(year) and rule.day >= 60) 1 else 0)) * s_per_day + rule.time + offset,
                    .julian_leap => |rule| (first_day + rule.day) * s_per_day + rule.time + offset,
                    .mwd => |rule| blk: {
                        const month_start = daysFromCivil(.{ .year = year, .month = rule.month, .day = 1 });
                        var day: i64 = 1 + @as(i64, weekdayFromDays(month_start).daysUntil(rule.day)) +
                            (@as(i64, rule.week) - 1) * 7;
                        if (day > rule.month.lastDay(year)) day -= 7;
                        break :blk (month_start + day - 1) * s_per_day + rule.time + offset;
                    },
                };
            }

            fn parse(str: []const u8) !DSTSpec {
                if (str.len == 0) return error.InvalidPosix;
                switch (str[0]) {
                    'J' => {
                        const julian = try parseNumber(str[1..], 365);
                        if (julian == 0) return error.InvalidPosix;
                        return .{ .julian = .{ .day = @intCast(julian) } };
                    },
                    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9' => {
                        const julian = try parseNumber(str, 365);
                        return .{ .julian_leap = .{ .day = @intCast(julian) } };
                    },
                    'M' => {
                        var i: usize = 1;
                        const m_end = std.mem.findScalarPos(u8, str, i, '.') orelse return error.InvalidPosix;
                        const month = try parseNumber(str[i..m_end], 12);
                        i = m_end + 1;
                        const w_end = std.mem.findScalarPos(u8, str, i, '.') orelse return error.InvalidPosix;
                        const week = try parseNumber(str[i..w_end], 5);
                        i = w_end + 1;
                        const day = try parseNumber(str[i..], 6);
                        if (month == 0 or week == 0) return error.InvalidPosix;
                        return .{
                            .mwd = .{
                                .month = @fromBackingInt(@intCast(month)),
                                .week = @intCast(week),
                                .day = @fromBackingInt(@intCast(day)),
                            },
                        };
                    },
                    else => return error.InvalidPosix,
                }
            }
        };

        /// Returned names borrow str; the caller retains it for the timezone lifetime.
        pub fn parse(str: []const u8) !Posix {
            var index: usize = 0;
            const standard = try parseName(str, &index);
            const offset = try parseTime(str, &index, 24);
            var result: Posix = .{ .std = standard, .std_offset = offset };
            if (index == str.len) return result;

            result.dst = try parseName(str, &index);
            if (index < str.len and str[index] != ',') {
                result.dst_offset = try parseTime(str, &index, 24);
            }
            // No host-specific default DST rules are available here.
            if (index == str.len or str[index] != ',') return error.InvalidPosix;
            index += 1;
            const separator = std.mem.findScalarPos(u8, str, index, ',') orelse return error.InvalidPosix;
            result.start = try parseRule(str[index..separator]);
            result.end = try parseRule(str[separator + 1 ..]);
            return result;
        }

        fn parseName(str: []const u8, index: *usize) ![]const u8 {
            if (index.* == str.len) return error.InvalidPosix;
            const quoted = str[index.*] == '<';
            if (quoted) index.* += 1;
            const start = index.*;
            while (index.* < str.len) : (index.* += 1) {
                const byte = str[index.*];
                if (std.ascii.isAlphabetic(byte) or
                    (quoted and (std.ascii.isDigit(byte) or byte == '+' or byte == '-'))) continue;
                break;
            }
            const name = str[start..index.*];
            if (name.len < 3) return error.InvalidPosix;
            if (quoted) {
                if (index.* == str.len or str[index.*] != '>') return error.InvalidPosix;
                index.* += 1;
            }
            return name;
        }

        fn parseNumber(str: []const u8, maximum: u16) !u16 {
            if (str.len == 0) return error.InvalidPosix;
            for (str) |byte| {
                if (!std.ascii.isDigit(byte)) return error.InvalidPosix;
            }
            const value = std.fmt.parseUnsigned(u16, str, 10) catch return error.InvalidPosix;
            if (value > maximum) return error.InvalidPosix;
            return value;
        }

        fn parseTime(str: []const u8, index: *usize, max_hours: u16) !Seconds {
            var negative = false;
            if (index.* < str.len and (str[index.*] == '+' or str[index.*] == '-')) {
                negative = str[index.*] == '-';
                index.* += 1;
            }
            var seconds: Seconds = 0;
            for (0..3) |part| {
                const start = index.*;
                while (index.* < str.len and std.ascii.isDigit(str[index.*])) index.* += 1;
                const value = try parseNumber(str[start..index.*], if (part == 0) max_hours else 59);
                seconds += @as(i64, value) * (switch (part) {
                    0 => @as(i64, s_per_hour),
                    1 => @as(i64, s_per_min),
                    else => 1,
                });
                if (index.* == str.len or str[index.*] != ':') break;
                if (part == 2) return error.InvalidPosix;
                index.* += 1;
            }
            return if (negative) -seconds else seconds;
        }

        fn parseRule(str: []const u8) !DSTSpec {
            const slash = std.mem.findScalar(u8, str, '/') orelse return DSTSpec.parse(str);
            var rule = try DSTSpec.parse(str[0..slash]);
            var index = slash + 1;
            const seconds = try parseTime(str, &index, 167);
            if (index != str.len) return error.InvalidPosix;
            switch (rule) {
                inline else => |*value| value.time = seconds,
            }
            return rule;
        }

        fn isDST(self: Posix, timestamp: Seconds) !bool {
            const start = self.start orelse return false;
            const end = self.end orelse return false;
            const standard = try std.math.sub(i64, timestamp, self.std_offset);
            const year = (try civilFromDays(@divFloor(standard, s_per_day))).year;
            // Signed transition hours can move an adjacent year's season into this year.
            for ([_]i32{ -1, 0, 1 }) |delta| {
                const season_year = std.math.add(i32, year, delta) catch continue;
                const start_s = start.transitionTime(season_year, self.std_offset);
                if (timestamp < start_s) continue;
                const dst_offset = self.dst_offset orelse self.std_offset - s_per_hour;
                var end_s = end.transitionTime(season_year, dst_offset);
                if (end_s < start_s) {
                    const next_year = std.math.add(i32, season_year, 1) catch return error.TimeOutOfRange;
                    end_s = end.transitionTime(next_year, dst_offset);
                }
                if (timestamp < end_s) return true;
            }
            return false;
        }

        pub fn adjust(self: Posix, timestamp: Seconds) !AdjustedTime {
            if (try self.isDST(timestamp)) {
                return .{
                    .designation = self.dst orelse self.std,
                    .timestamp = try std.math.sub(i64, timestamp, self.dst_offset orelse self.std_offset - s_per_hour),
                    .is_dst = true,
                };
            }
            return .{
                .designation = self.std,
                .timestamp = try std.math.sub(i64, timestamp, self.std_offset),
                .is_dst = false,
            };
        }
    };

    pub const TZInfo = struct {
        allocator: std.mem.Allocator,
        transitions: []const Transition,
        timetypes: []const Timetype,
        footer: ?[]const u8,
        posix_tz: ?Posix,

        const Timetype = struct {
            offset: i32,
            flags: u8,
            name_data: [6:0]u8,

            pub fn name(self: *const Timetype) [:0]const u8 {
                return std.mem.sliceTo(self.name_data[0..], 0);
            }

            pub fn isDst(self: Timetype) bool {
                return (self.flags & 0x01) > 0;
            }

            pub fn standardTimeIndicator(self: Timetype) bool {
                return (self.flags & 0x02) > 0;
            }

            pub fn utIndicator(self: Timetype) bool {
                return (self.flags & 0x04) > 0;
            }
        };

        const Transition = struct {
            ts: Seconds,
            timetype: *Timetype,

            fn compareTimestamp(timestamp: Seconds, transition: Transition) std.math.Order {
                return std.math.order(timestamp, transition.ts);
            }
        };

        const Header = extern struct {
            magic: [4]u8,
            version: u8,
            reserved: [15]u8,
            counts: extern struct {
                isutcnt: u32,
                isstdcnt: u32,
                leapcnt: u32,
                timecnt: u32,
                typecnt: u32,
                charcnt: u32,
            },
        };

        pub fn parse(allocator: std.mem.Allocator, reader: *std.Io.Reader) !TZInfo {
            var legacy_header = try reader.takeStruct(Header, .big);
            if (!std.mem.eql(u8, &legacy_header.magic, "TZif")) return error.BadHeader;
            if (legacy_header.version != 0 and legacy_header.version != '2' and legacy_header.version != '3') return error.BadVersion;

            if (legacy_header.version == 0) {
                return parseBlock(allocator, reader, legacy_header, true);
            }

            const skipv = @as(u64, legacy_header.counts.timecnt) * 5 +
                @as(u64, legacy_header.counts.typecnt) * 6 +
                legacy_header.counts.charcnt +
                @as(u64, legacy_header.counts.leapcnt) * 8 +
                legacy_header.counts.isstdcnt +
                legacy_header.counts.isutcnt;

            reader.discardAll64(skipv) catch |err| switch (err) {
                error.EndOfStream => return error.BadHeader,
                else => return err,
            };

            var header = try reader.takeStruct(Header, .big);
            if (!std.mem.eql(u8, &header.magic, "TZif")) return error.BadHeader;
            if (header.version != '2' and header.version != '3') return error.BadVersion;

            return parseBlock(allocator, reader, header, false);
        }

        fn parseBlock(allocator: std.mem.Allocator, reader: *std.Io.Reader, header: Header, legacy: bool) !TZInfo {
            if (header.counts.isstdcnt != 0 and header.counts.isstdcnt != header.counts.typecnt) return error.Malformed;
            if (header.counts.isutcnt != 0 and header.counts.isutcnt != header.counts.typecnt) return error.Malformed;
            if (header.counts.typecnt == 0) return error.Malformed;
            if (header.counts.charcnt == 0) return error.Malformed;
            if (header.counts.charcnt > 256 + 6) return error.Malformed;

            var transitions = try allocator.alloc(Transition, header.counts.timecnt);
            errdefer allocator.free(transitions);
            var timetypes = try allocator.alloc(Timetype, header.counts.typecnt);
            errdefer allocator.free(timetypes);

            var i: usize = 0;
            while (i < header.counts.timecnt) : (i += 1) {
                transitions[i].ts = if (legacy) try reader.takeInt(i32, .big) else try reader.takeInt(i64, .big);
                if (i > 0 and transitions[i].ts <= transitions[i - 1].ts) return error.Malformed;
            }

            i = 0;
            while (i < header.counts.timecnt) : (i += 1) {
                const tt = try reader.takeByte();
                if (tt >= timetypes.len) return error.Malformed;
                transitions[i].timetype = &timetypes[tt];
            }

            i = 0;
            while (i < header.counts.typecnt) : (i += 1) {
                const offset = try reader.takeInt(i32, .big);
                if (offset == std.math.minInt(i32)) return error.Malformed;
                const dst = try reader.takeByte();
                if (dst != 0 and dst != 1) return error.Malformed;
                const idx = try reader.takeByte();
                if (idx > header.counts.charcnt - 1) return error.Malformed;
                timetypes[i] = .{
                    .offset = offset,
                    .flags = dst,
                    .name_data = undefined,
                };
                timetypes[i].name_data[0] = idx;
            }

            var designators_data: [256 + 6]u8 = undefined;
            try reader.readSliceAll(designators_data[0..header.counts.charcnt]);
            const designators = designators_data[0..header.counts.charcnt];
            if (designators[designators.len - 1] != 0) return error.Malformed;

            for (timetypes) |*tt| {
                const name = std.mem.sliceTo(designators[tt.name_data[0]..], 0);
                if (name.len > 6) return error.Malformed;
                @memcpy(tt.name_data[0..name.len], name);
                tt.name_data[name.len] = 0;
            }

            i = 0;
            var previous_leap_occurrence: ?i64 = null;
            var previous_leap_correction: ?i32 = null;
            while (i < header.counts.leapcnt) : (i += 1) {
                const occur: i64 = if (legacy) try reader.takeInt(i32, .big) else try reader.takeInt(i64, .big);
                if (occur < 0) return error.Malformed;
                if (previous_leap_occurrence) |prev| {
                    if (prev + 2419199 > occur) return error.Malformed;
                }
                if (occur > std.math.maxInt(i48)) return error.Malformed;

                const corr = try reader.takeInt(i32, .big);
                if (i == 0 and corr != -1 and corr != 1) return error.Malformed;
                if (previous_leap_correction) |prev| {
                    if (@abs(@as(i64, corr) - prev) != 1) return error.Malformed;
                }
                if (corr > std.math.maxInt(i16)) return error.Malformed;

                previous_leap_occurrence = occur;
                previous_leap_correction = corr;
            }

            i = 0;
            while (i < header.counts.isstdcnt) : (i += 1) {
                const stdtime = try reader.takeByte();
                if (stdtime > 1) return error.Malformed;
                if (stdtime == 1) timetypes[i].flags |= 0x02;
            }

            i = 0;
            while (i < header.counts.isutcnt) : (i += 1) {
                const ut = try reader.takeByte();
                if (ut > 1) return error.Malformed;
                if (ut == 1) {
                    timetypes[i].flags |= 0x04;
                    if (!timetypes[i].standardTimeIndicator()) return error.Malformed;
                }
            }

            var footer: ?[]const u8 = null;
            errdefer if (footer) |ft| allocator.free(ft);
            var posix: ?Posix = null;
            if (!legacy) {
                if ((try reader.takeByte()) != '\n') return error.Malformed;
                const footer_mem = reader.takeDelimiterExclusive('\n') catch |err| switch (err) {
                    error.StreamTooLong => return error.OverlargeFooter,
                    else => return err,
                };
                if (footer_mem.len != 0) {
                    footer = try allocator.dupe(u8, footer_mem);
                    posix = try Posix.parse(footer.?);
                }
            }

            return .{
                .allocator = allocator,
                .transitions = transitions,
                .timetypes = timetypes,
                .footer = footer,
                .posix_tz = posix,
            };
        }

        pub fn deinit(self: TZInfo) void {
            if (self.footer) |footer| self.allocator.free(footer);
            self.allocator.free(self.transitions);
            self.allocator.free(self.timetypes);
        }

        pub fn adjust(self: TZInfo, timestamp: Seconds) !AdjustedTime {
            if ((self.transitions.len == 0 or self.transitions[self.transitions.len - 1].ts <= timestamp) and self.posix_tz != null) {
                const posix = self.posix_tz.?;
                return posix.adjust(timestamp);
            }

            const next = std.sort.upperBound(Transition, self.transitions, timestamp, Transition.compareTimestamp);
            // Type 0 applies before the first transition and when there are no transitions.
            const timetype = if (next == 0) &self.timetypes[0] else self.transitions[next - 1].timetype;
            return .{
                .designation = timetype.name(),
                .timestamp = try std.math.add(i64, timestamp, timetype.offset),
                .is_dst = timetype.isDst(),
            };
        }
    };

    pub const Month = enum(u4) {
        jan = 1,
        feb,
        mar,
        apr,
        may,
        jun,
        jul,
        aug,
        sep,
        oct,
        nov,
        dec,

        pub fn lastDay(self: Month, year: i32) u5 {
            const m: u5 = @backingInt(self);
            if (m == 2) return if (isLeapYearI32(year)) 29 else 28;
            return 30 | (m ^ (m >> 3));
        }
    };

    pub const Weekday = enum(u3) {
        sun = 0,
        mon,
        tue,
        wed,
        thu,
        fri,
        sat,

        pub fn daysUntil(self: Weekday, other: Weekday) u3 {
            const d: u8 = @as(u8, @backingInt(other)) -% @as(u8, @backingInt(self));
            return if (d <= 6) @intCast(d) else @intCast(d +% 7);
        }
    };

    pub const Date = struct {
        year: i32,
        month: Month,
        day: u5,
    };

    pub const Time = struct {
        year: i32 = 1970,
        month: Month = .jan,
        day: u5 = 1,
        hour: u5 = 0,
        minute: u6 = 0,
        second: u6 = 0,
    };

    /// Converts epoch seconds, with any desired offset already applied, to calendar fields.
    pub fn timeFromEpoch(timestamp: Seconds) !Time {
        const date = try civilFromDays(daysSinceEpoch(timestamp));
        const seconds = @mod(timestamp, s_per_day);
        return .{
            .year = date.year,
            .month = date.month,
            .day = date.day,
            .hour = @intCast(@divFloor(seconds, s_per_hour)),
            .minute = @intCast(@divFloor(@mod(seconds, s_per_hour), s_per_min)),
            .second = @intCast(@mod(seconds, s_per_min)),
        };
    }

    fn isLeapYearI32(year: i32) bool {
        const d: i32 = if (@mod(year, 100) != 0) 4 else 16;
        return (year & (d - 1)) == 0;
    }

    pub fn weekdayFromDays(days: Days) Weekday {
        return @fromBackingInt(@intCast(@mod(@mod(days, 7) + 4, 7)));
    }

    /// Reject epoch days outside the signed Gregorian year representation.
    pub fn civilFromDays(days: Days) !Date {
        const first = comptime daysFromCivil(.{ .year = std.math.minInt(i32), .month = .jan, .day = 1 });
        const last = comptime daysFromCivil(.{ .year = std.math.maxInt(i32), .month = .dec, .day = 31 });
        if (days < first or days > last) return error.TimeOutOfRange;
        const z = days + 719468;
        const era = @divFloor(z, days_per_era);
        const doe: u32 = @intCast(z - era * days_per_era);
        const yoe: u32 = @intCast(
            @divFloor(
                doe -
                    @divFloor(doe, 1460) +
                    @divFloor(doe, 36524) -
                    @divFloor(doe, 146096),
                365,
            ),
        );
        const y = @as(i64, yoe) + era * 400;
        const doy = doe - (365 * yoe + @divFloor(yoe, 4) - @divFloor(yoe, 100));
        const mp = @divFloor(5 * doy + 2, 153);
        const d = doy - @divFloor(153 * mp + 2, 5) + 1;
        const m = if (mp < 10) mp + 3 else mp - 9;
        return .{
            .year = @intCast(if (m <= 2) y + 1 else y),
            .month = @fromBackingInt(@intCast(m)),
            .day = @truncate(d),
        };
    }

    /// Converts a valid Gregorian date to signed epoch days.
    pub fn daysFromCivil(date: Date) Days {
        const m = @backingInt(date.month);
        const y = @as(i64, date.year) - @as(i64, if (m <= 2) 1 else 0);
        const era = @divFloor(y, 400);
        const yoe: u32 = @intCast(y - era * 400);
        const doy = blk: {
            const a: u32 = if (m > 2) m - 3 else m + 9;
            const b = a * 153 + 2;
            break :blk @divFloor(b, 5) + date.day - 1;
        };
        const doe: i32 = @intCast(yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy);
        return era * days_per_era + doe - 719468;
    }

    pub fn daysSinceEpoch(timestamp: Seconds) Days {
        return @divFloor(timestamp, s_per_day);
    }

    /// Loads an already validated IANA name, or the system timezone when null.
    pub fn loadTimeZoneByName(allocator: std.mem.Allocator, timezone: ?[]const u8) !TZInfo {
        if (timezone) |name| return loadZoneinfoByName(allocator, name);
        return loadZoneinfoAbsolute(allocator, "/etc/localtime");
    }

    fn loadZoneinfoAbsolute(allocator: std.mem.Allocator, abs_path: []const u8) !TZInfo {
        const io = std.Options.debug_io;
        const f = try std.Io.Dir.openFileAbsolute(io, abs_path, .{});
        defer f.close(io);
        var io_buffer: [2048]u8 = undefined;
        var reader = std.Io.File.Reader.init(f, io, &io_buffer);
        return TZInfo.parse(allocator, &reader.interface);
    }

    fn loadZoneinfoByName(allocator: std.mem.Allocator, name: []const u8) !TZInfo {
        if (!isSafeZoneName(name)) return error.InvalidTimezone;
        const io = std.Options.debug_io;
        const zone_dirs = [_][]const u8{
            "/usr/share/zoneinfo/",
            "/usr/share/lib/zoneinfo/",
            "/usr/lib/locale/TZ/",
            "/share/zoneinfo/",
            "/etc/zoneinfo/",
        };

        for (zone_dirs) |zone_dir| {
            var dir = std.Io.Dir.openDirAbsolute(io, zone_dir, .{}) catch continue;
            defer dir.close(io);

            const f = dir.openFile(io, name, .{}) catch continue;
            defer f.close(io);
            var io_buffer: [2048]u8 = undefined;
            var reader = std.Io.File.Reader.init(f, io, &io_buffer);
            return TZInfo.parse(allocator, &reader.interface);
        }

        return error.FileNotFound;
    }

    fn isSafeZoneName(name: []const u8) bool {
        if (name.len == 0 or name[0] == '/' or name[name.len - 1] == '/') return false;
        var it = std.mem.splitScalar(u8, name, '/');
        while (it.next()) |seg| {
            if (seg.len == 0 or seg[0] == '.') return false;
            if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
            for (seg) |ch| {
                const ok = std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '-' or ch == '+' or ch == '.';
                if (!ok) return false;
            }
        }
        return true;
    }
};
