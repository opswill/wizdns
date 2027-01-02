// Config parser public api tests.

const std = @import("std");
const wizdns = @import("wizdns");

const parser = wizdns.config.parser;

fn parseJsonValue(allocator: std.mem.Allocator, text: []const u8) !std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, allocator, text, .{});
}

test "config.parser: parseStringArray and parseEdnsMatch expose direct contracts" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var string_array = try parseJsonValue(allocator, "[\"A\",\"AAAA\"]");
    defer string_array.deinit();
    const values = try parser.parseStringArray(string_array.value, allocator, "qtype");
    try std.testing.expectEqual(@as(usize, 2), values.len);
    try std.testing.expectEqualStrings("A", values[0]);
    try std.testing.expectEqualStrings("AAAA", values[1]);

    var empty_array = try parseJsonValue(allocator, "[]");
    defer empty_array.deinit();
    try std.testing.expectError(error.EmptyStringArray, parser.parseStringArray(empty_array.value, allocator, "qtype"));

    var edns_obj = try parseJsonValue(allocator, "{\"dnssec_ok\":true}");
    defer edns_obj.deinit();
    const value_match = try parser.parseEdnsMatch(edns_obj.value, "request.match.edns");
    try std.testing.expectEqual(@as(?bool, true), value_match.dnssec_ok);

    var edns_bool = try parseJsonValue(allocator, "true");
    defer edns_bool.deinit();
    try std.testing.expectError(error.InvalidEdnsMatch, parser.parseEdnsMatch(edns_bool.value, "request.match.edns"));
}

test "config.parser: parseModifyAction and parseActions preserve action semantics" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var modify_json = try parseJsonValue(allocator,
        \\{
        \\  "remove": ["edns.ecs"],
        \\  "set": {
        \\    "rdata": { "addr": ["1.2.3.4"] }, "ttl": 120
        \\  }
        \\}
    );
    defer modify_json.deinit();

    const modify = try parser.parseModifyAction(modify_json.value, allocator, "modify");
    try std.testing.expect(modify.remove != null);
    try std.testing.expect(modify.remove.?.edns_ecs);
    try std.testing.expect(modify.set != null);
    try std.testing.expect(modify.set.?.rdata != null);
    try std.testing.expectEqual(@as(?u32, 120), modify.set.?.ttl);
    try std.testing.expectEqual(@as(usize, 1), modify.set.?.rdata.?.addr.len);
    try std.testing.expectEqualStrings("1.2.3.4", modify.set.?.rdata.?.addr[0]);

    var actions_json = try parseJsonValue(allocator,
        \\[
        \\  { "forward": { "upstream": "u1" } },
        \\  { "continue": { "mark": "retry" } },
        \\  { "reject": { "drop": true } },
        \\  { "modify": { "set": { "rdata": { "addr": ["5.6.7.8"] }, "ttl": 30 } } }
        \\]
    );
    defer actions_json.deinit();

    const actions = try parser.parseActions(actions_json.value, allocator, "actions");
    try std.testing.expectEqual(@as(usize, 4), actions.len);
    try std.testing.expect(actions[0] == .forward);
    try std.testing.expectEqualStrings("u1", actions[0].forward.upstream);
    try std.testing.expect(actions[1] == .@"continue");
    try std.testing.expectEqualStrings("retry", actions[1].@"continue".mark.?);
    try std.testing.expect(actions[2] == .reject);
    try std.testing.expectEqual(@as(?bool, true), actions[2].reject.drop);
    try std.testing.expect(actions[3] == .modify);
    try std.testing.expectEqual(@as(?u32, 30), actions[3].modify.set.?.ttl);
}

test "config.parser: parseModifyAction rejects unknown fields and duplicate remove paths" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var unknown_field = try parseJsonValue(allocator,
        \\{"remove":["edns.ecs"],"sett":{}}
    );
    defer unknown_field.deinit();
    try std.testing.expectError(error.UnknownConfigField, parser.parseModifyAction(unknown_field.value, allocator, "modify"));

    var unknown_set_field = try parseJsonValue(allocator,
        \\{
        \\  "set": {
        \\    "edns": { "cookie": true }
        \\  }
        \\}
    );
    defer unknown_set_field.deinit();

    try std.testing.expectError(error.InvalidEdnsModify, parser.parseModifyAction(unknown_set_field.value, allocator, "modify"));

    var duplicate_remove_path = try parseJsonValue(allocator,
        \\{
        \\  "remove": ["edns.ecs", "edns.ecs"]
        \\}
    );
    defer duplicate_remove_path.deinit();

    try std.testing.expectError(error.DuplicateModifyRemovePath, parser.parseModifyAction(duplicate_remove_path.value, allocator, "modify"));
}

test "config.parser: parseRequestMatch handles nested request conditions" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var match_json = try parseJsonValue(allocator,
        \\{
        \\  "and": [
        \\    { "qname": { "full": ["example.com"] } },
        \\    { "not": { "exists": { "edns": true } } }
        \\  ]
        \\}
    );
    defer match_json.deinit();

    const match = try parser.parseRequestMatch(match_json.value, allocator, "request.match");
    try std.testing.expect(match == .@"and");
    try std.testing.expectEqual(@as(usize, 2), match.@"and".len);
    try std.testing.expect(match.@"and"[0] == .qname);
    try std.testing.expectEqualStrings("example.com", match.@"and"[0].qname.full.?[0]);
    try std.testing.expect(match.@"and"[1] == .not);
    try std.testing.expect(match.@"and"[1].not.* == .exists);
    try std.testing.expect(match.@"and"[1].not.*.exists.edns != null);
    try std.testing.expect(match.@"and"[1].not.*.exists.edns.? == .present);
    try std.testing.expect(match.@"and"[1].not.*.exists.edns.?.present);
}

test "config.parser: address matchers compile IP prefixes once" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var valid_json = try parseJsonValue(allocator,
        \\{ "source_addr": [" 10.0.0.1 ", "2001:db8::/32"] }
    );
    defer valid_json.deinit();
    const match = try parser.parseRequestMatch(valid_json.value, allocator, "request.match");
    const prefixes = match.source_addr.addrs.?;
    try std.testing.expectEqual(@as(usize, 2), prefixes.len);
    try std.testing.expectEqual(@as(u8, 32), prefixes[0].prefix_bits);
    const source = try wizdns.platform.compat.dns_resolve.parseIpLiteral("10.0.0.1", 0);
    try std.testing.expect(prefixes[0].matches(try source.getIpBytes()));

    var invalid_json = try parseJsonValue(allocator,
        \\{ "source_addr": ["not-an-ip"] }
    );
    defer invalid_json.deinit();
    try std.testing.expectError(error.InvalidIpAddress, parser.parseRequestMatch(invalid_json.value, allocator, "request.match"));

    var empty_json = try parseJsonValue(allocator,
        \\{ "source_addr": [] }
    );
    defer empty_json.deinit();
    try std.testing.expectError(error.EmptyAddrMatcher, parser.parseRequestMatch(empty_json.value, allocator, "request.match"));
}

test "config.parser: time range is compiled once" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var match_json = try parseJsonValue(allocator,
        \\{
        \\  "time_range": [{
        \\    "start_time": "23:30",
        \\    "end_time": "01:15",
        \\    "weekdays": [1, 3, 7],
        \\    "date_range": { "start_date": "2024-02-29", "end_date": "2024-03-01" }
        \\  }]
        \\}
    );
    defer match_json.deinit();

    const match = try parser.parseRequestMatch(match_json.value, allocator, "request.match");
    try std.testing.expect(match == .time_range);
    const range = match.time_range[0];
    try std.testing.expectEqual(@as(u16, 23 * 60 + 30), range.start_minutes);
    try std.testing.expectEqual(@as(u16, 60 + 15), range.end_minutes);
    try std.testing.expectEqual(@as(?u8, 0b1000101), range.weekdays_mask);
    try std.testing.expectEqual(@as(u32, 20240229), range.date_range.?.start_date);
    try std.testing.expectEqual(@as(u32, 20240301), range.date_range.?.end_date);
}

test "config.parser: weekdays reject duplicates and accept all seven days" {
    const allocator = std.testing.allocator;
    const cases = .{
        .{ "[1,1]", false },
        .{ "[1,2,3,4,5,6,7,1]", false },
        .{ "[7,6,5,4,3,2,1]", true },
    };
    inline for (cases) |case| {
        var parsed = try parseJsonValue(
            allocator,
            "{\"time_range\":[{\"start_time\":\"00:00\",\"end_time\":\"23:59\",\"weekdays\":" ++ case[0] ++ "}]}",
        );
        defer parsed.deinit();

        if (parser.parseRequestMatch(parsed.value, allocator, "request.match")) |match| {
            defer allocator.free(match.time_range);
            try std.testing.expect(case[1]);
            try std.testing.expectEqual(@as(?u8, 0b1111111), match.time_range[0].weekdays_mask);
        } else |err| {
            try std.testing.expect(!case[1]);
            try std.testing.expectEqual(error.InvalidWeekdaysValue, err);
        }
    }
}

test "config.parser: parse request exists mark and response exists edns" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var req_json = try parseJsonValue(allocator,
        \\{
        \\  "exists": {
        \\    "mark": true,
        \\    "edns": { "cookie": false }
        \\  }
        \\}
    );
    defer req_json.deinit();

    const req_match = try parser.parseRequestMatch(req_json.value, allocator, "request.match");
    try std.testing.expect(req_match == .exists);
    try std.testing.expectEqual(@as(?bool, true), req_match.exists.mark);
    try std.testing.expect(req_match.exists.edns != null);
    try std.testing.expect(req_match.exists.edns.? == .fields);
    try std.testing.expectEqual(@as(?bool, false), req_match.exists.edns.?.fields.cookie);

    var resp_json = try parseJsonValue(allocator,
        \\{
        \\  "exists": {
        \\    "answer": true,
        \\    "edns": { "ecs": true, "padding": false }
        \\  }
        \\}
    );
    defer resp_json.deinit();

    const resp_match = try parser.parseResponseMatch(resp_json.value, allocator, "response.match");
    try std.testing.expect(resp_match == .exists);
    try std.testing.expectEqual(@as(?bool, true), resp_match.exists.answer);
    try std.testing.expect(resp_match.exists.edns != null);
    try std.testing.expect(resp_match.exists.edns.? == .fields);
    try std.testing.expectEqual(@as(?bool, true), resp_match.exists.edns.?.fields.ecs);
    try std.testing.expectEqual(@as(?bool, false), resp_match.exists.edns.?.fields.padding);
}

test "config.parser: parseResponseMatch handles RR match payloads" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var match_json = try parseJsonValue(allocator,
        \\{
        \\  "answer": {
        \\    "type": ["A"],
        \\    "name": { "suffix": ["example.com"] }
        \\  }
        \\}
    );
    defer match_json.deinit();

    const match = try parser.parseResponseMatch(match_json.value, allocator, "response.match");
    try std.testing.expect(match == .answer);
    try std.testing.expectEqual(@as(usize, 1), match.answer.type.?.len);
    try std.testing.expectEqualStrings("A", match.answer.type.?[0]);
    try std.testing.expect(match.answer.name != null);
    try std.testing.expectEqualStrings("example.com", match.answer.name.?.suffix.?[0]);
}

test "config.parser: match and action objects must contain exactly one semantic field" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var request_match_json = try parseJsonValue(allocator,
        \\{
        \\  "qname": { "suffix": ["example.com"] },
        \\  "qtype": ["A"]
        \\}
    );
    defer request_match_json.deinit();
    try std.testing.expectError(error.AmbiguousMatchFormat, parser.parseRequestMatch(request_match_json.value, allocator, "request.match"));

    var response_match_json = try parseJsonValue(allocator,
        \\{
        \\  "rcode": ["0"],
        \\  "answer": { "type": ["A"] }
        \\}
    );
    defer response_match_json.deinit();
    try std.testing.expectError(error.AmbiguousMatchFormat, parser.parseResponseMatch(response_match_json.value, allocator, "response.match"));

    var actions_json = try parseJsonValue(allocator,
        \\[
        \\  {
        \\    "forward": { "upstream": "u1" },
        \\    "modify": { "remove": ["edns.ecs"] }
        \\  }
        \\]
    );
    defer actions_json.deinit();
    try std.testing.expectError(error.AmbiguousActionFormat, parser.parseActions(actions_json.value, allocator, "actions"));
}

test "config.parser: nested matcher objects reject unknown fields and empty flags" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var request_flags_unknown = try parseJsonValue(allocator,
        \\{
        \\  "flags": { "ra": true }
        \\}
    );
    defer request_flags_unknown.deinit();
    try std.testing.expectError(error.UnknownConfigField, parser.parseRequestMatch(request_flags_unknown.value, allocator, "request.match"));

    var request_flags_empty = try parseJsonValue(allocator,
        \\{
        \\  "flags": {}
        \\}
    );
    defer request_flags_empty.deinit();
    try std.testing.expectError(error.EmptyFlagsMatch, parser.parseRequestMatch(request_flags_empty.value, allocator, "request.match"));

    var response_text_resource = try parseJsonValue(allocator,
        \\{
        \\  "answer": {
        \\    "rdata": {
        \\      "text": { "resource": ["txt-resource"] }
        \\    }
        \\  }
        \\}
    );
    defer response_text_resource.deinit();
    try std.testing.expectError(error.UnknownConfigField, parser.parseResponseMatch(response_text_resource.value, allocator, "response.match"));

    var qname_typo = try parseJsonValue(allocator,
        \\{
        \\  "qname": { "ful": ["example.com"] }
        \\}
    );
    defer qname_typo.deinit();
    try std.testing.expectError(error.UnknownConfigField, parser.parseRequestMatch(qname_typo.value, allocator, "request.match"));

    var rr_typo = try parseJsonValue(allocator,
        \\{
        \\  "answer": {
        \\    "rtype": ["A"]
        \\  }
        \\}
    );
    defer rr_typo.deinit();
    try std.testing.expectError(error.UnknownConfigField, parser.parseResponseMatch(rr_typo.value, allocator, "response.match"));
}

test "config.parser: logical match arrays cannot be empty" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    var request_and_empty = try parseJsonValue(allocator,
        \\{
        \\  "and": []
        \\}
    );
    defer request_and_empty.deinit();
    try std.testing.expectError(error.EmptyLogicalMatch, parser.parseRequestMatch(request_and_empty.value, allocator, "request.match"));

    var response_or_empty = try parseJsonValue(allocator,
        \\{
        \\  "or": []
        \\}
    );
    defer response_or_empty.deinit();
    try std.testing.expectError(error.EmptyLogicalMatch, parser.parseResponseMatch(response_or_empty.value, allocator, "response.match"));
}

test "config.parser: malformed time range fields fail during parsing" {
    const cases = .{
        .{ "\"start_time\":\"+1:00\",\"end_time\":\"23:59\"", error.InvalidTimeFormat },
        .{ "\"start_time\":\"00:00\",\"end_time\":\"23:59\",\"timezone\":\"UTC++1:00\"", error.InvalidTimezoneFormat },
    };
    inline for (cases) |case| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const allocator = arena.allocator();
        var parsed = try parseJsonValue(allocator, "{\"time_range\":[{" ++ case[0] ++ "}]}");
        defer parsed.deinit();
        try std.testing.expectError(case[1], parser.parseRequestMatch(parsed.value, allocator, "request.match"));
    }
}

test "config.parser: DNS name escapes are compiled once and keywords stay literal" {
    var parsed = try parseJsonValue(std.testing.allocator,
        \\{"qname":{"full":["A\\046B.test."],"prefix":["x\\."],"suffix":[".x\\092.test"],"keyword":["\\046"]}}
    );
    defer parsed.deinit();
    const match = try parser.parseRequestMatch(parsed.value, std.testing.allocator, "request.match");
    defer wizdns.internals.config_match_primitives.freeRequestMatch(std.testing.allocator, &match);
    try std.testing.expectEqualStrings("A\\.B.test", match.qname.full.?[0]);
    try std.testing.expectEqualStrings("x\\.", match.qname.prefix.?[0]);
    try std.testing.expectEqualStrings(".x\\\\.test", match.qname.suffix.?[0]);
    try std.testing.expectEqualStrings("\\046", match.qname.keyword.?[0]);
    var invalid = try parseJsonValue(std.testing.allocator,
        \\{"qname":{"suffix":["ok.test","a\\256.test"]}}
    );
    defer invalid.deinit();
    try std.testing.expectError(error.InvalidDomainName, parser.parseRequestMatch(invalid.value, std.testing.allocator, "request.match"));
}

test "response rewrite rejects the reserved TTL bit" {
    const allocator = std.testing.allocator;
    var input = try parseJsonValue(allocator,
        \\{"set":{"ttl":2147483648}}
    );
    defer input.deinit();
    try std.testing.expectError(error.InvalidTTL, parser.parseModifyAction(input.value, allocator, "modify"));
}

test "config.parser: cache policy is boolean and TTL belongs to set" {
    const a = std.testing.allocator;
    var invalid = try parseJsonValue(a,
        \\{"set":{"cache":0}}
    );
    defer invalid.deinit();
    try std.testing.expectError(error.InvalidModifyCacheType, parser.parseModifyAction(invalid.value, a, "modify"));
    var legacy = try parseJsonValue(a,
        \\{"set":{"rdata":{"ttl":60}}}
    );
    defer legacy.deinit();
    try std.testing.expectError(error.UnknownConfigField, parser.parseModifyAction(legacy.value, a, "modify"));
    var input = try parseJsonValue(a,
        \\{"set":{"cache":false,"ttl":0}}
    );
    defer input.deinit();
    const action = wizdns.config.types.Action{ .modify = try parser.parseModifyAction(input.value, a, "modify") };
    try std.testing.expect(!action.modify.set.?.cache.?);
    try std.testing.expectEqual(0, action.modify.set.?.ttl.?);
    try std.testing.expect(!action.isValidInRequest());
    try std.testing.expect(action.isValidInResponse());
}
