// Compiles and owns rule regular expressions for the RuleEngine lifetime.

const std = @import("std");
const types = @import("../config/mod.zig").types;
const pcre2 = @import("../platform/mod.zig").bindings.regex;

const PatternSet = struct {
    entries: std.StringHashMapUnmanaged(*pcre2.pcre2_code) = .empty,

    fn add(self: *PatternSet, allocator: std.mem.Allocator, patterns: []const []const u8, comptime compile: anytype) !void {
        for (patterns) |pattern| {
            if (self.entries.contains(pattern)) continue;
            var diagnostic: pcre2.CompileDiagnostic = .{};
            const code = try compile(pattern, &diagnostic);
            errdefer pcre2.pcre2_code_free_8(code);
            try self.entries.put(allocator, pattern, code);
        }
    }

    fn deinit(self: *PatternSet, allocator: std.mem.Allocator) void {
        var it = self.entries.valueIterator();
        while (it.next()) |code| pcre2.pcre2_code_free_8(code.*);
        self.entries.deinit(allocator);
    }

    pub fn matchAny(self: *const PatternSet, patterns: []const []const u8, subject: []const u8) !bool {
        if (patterns.len == 0) return false;
        var scratch = try pcre2.MatchScratch.init();
        defer scratch.deinit();
        for (patterns) |pattern| {
            const code = self.entries.get(pattern) orelse return error.UncompiledRegex;
            if (try scratch.match(code, subject)) return true;
        }
        return false;
    }
};

pub const RegexStore = struct {
    allocator: std.mem.Allocator,
    domain: PatternSet = .{},
    text: PatternSet = .{},

    pub fn build(allocator: std.mem.Allocator, rules: []const types.Rule) !RegexStore {
        var store = RegexStore{ .allocator = allocator };
        errdefer store.deinit();

        for (rules) |rule| {
            if (rule.request) |request_rules| {
                for (request_rules) |request_rule| try store.addRequestMatch(request_rule.match);
            }
            if (rule.response) |response_rules| {
                for (response_rules) |response_rule| try store.addResponseMatch(response_rule.match);
            }
        }
        return store;
    }

    pub fn deinit(self: *RegexStore) void {
        self.domain.deinit(self.allocator);
        self.text.deinit(self.allocator);
        self.* = .{ .allocator = self.allocator };
    }

    fn addDomainMatcher(self: *RegexStore, matcher: types.DomainMatcher) !void {
        if (matcher.regex) |patterns| try self.domain.add(self.allocator, patterns, pcre2.compileDomainCode);
    }

    fn addRrMatch(self: *RegexStore, matcher: types.RRMatch) !void {
        if (matcher.name) |name| try self.addDomainMatcher(name);
        if (matcher.rdata) |rdata| {
            if (rdata.domain) |domain| try self.addDomainMatcher(domain);
            if (rdata.text) |text| {
                if (text.regex) |patterns| try self.text.add(self.allocator, patterns, pcre2.compileCode);
            }
        }
    }

    fn addRequestMatch(self: *RegexStore, matcher: types.RequestMatch) !void {
        switch (matcher) {
            .@"and", .@"or" => |children| for (children) |child| try self.addRequestMatch(child),
            .not => |child| try self.addRequestMatch(child.*),
            .qname => |domain| try self.addDomainMatcher(domain),
            else => {},
        }
    }

    fn addResponseMatch(self: *RegexStore, matcher: types.ResponseMatch) !void {
        switch (matcher) {
            .@"and", .@"or" => |children| for (children) |child| try self.addResponseMatch(child),
            .not => |child| try self.addResponseMatch(child.*),
            .answer, .authority, .additional => |rr| try self.addRrMatch(rr),
            else => {},
        }
    }
};
