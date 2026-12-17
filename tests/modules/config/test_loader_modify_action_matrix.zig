// Config loader modify action matrix tests.

const std = @import("std");
const wizdns = @import("wizdns");
const tmpdir = @import("../../support/core/tmpdir.zig");

const config = wizdns.config;

const SuccessCase = struct {
    name: []const u8,
    content: []const u8,
    expect_set_edns_ecs: ?[]const u8 = null,
    expect_set_rdata_addr: ?[]const u8 = null,
    expect_set_rdata_ttl: ?u32 = null,
    expect_remove_edns_ecs: bool = false,
    response_phase: bool = false,
};

const ErrorCase = struct {
    name: []const u8,
    content: []const u8,
    expected_error: anyerror,
};

fn loadFixtureConfig(allocator: std.mem.Allocator, content: []const u8) !std.json.Parsed(config.types.Config) {
    var t = tmpdir.Tmp.init();
    defer t.deinit();

    try tmpdir.writeFile(t.dir(), "config.json", content);
    const path = try t.pathAlloc(allocator, "config.json");
    defer allocator.free(path);

    return config.loader.load(std.testing.io, allocator, path);
}

test "config.loader: modify action matrix covers valid set/remove combinations" {
    const allocator = std.testing.allocator;

    const cases = [_]SuccessCase{
        .{
            .name = "set edns ecs only",
            .content = @embedFile("fixtures/modify_matrix/valid_set_edns_ecs.json"),
            .expect_set_edns_ecs = "1.2.3.0/24",
        },
        .{
            .name = "remove edns ecs only",
            .content = @embedFile("fixtures/modify_matrix/valid_remove_edns_ecs.json"),
            .expect_remove_edns_ecs = true,
        },
        .{
            .name = "set rdata and remove edns ecs",
            .content = @embedFile("fixtures/modify_matrix/valid_set_rdata_and_remove.json"),
            .expect_set_rdata_addr = "5.6.7.8",
            .expect_set_rdata_ttl = 120,
            .expect_remove_edns_ecs = true,
            .response_phase = true,
        },
        .{
            .name = "set edns and set rdata",
            .content = @embedFile("fixtures/modify_matrix/valid_set_edns_and_rdata.json"),
            .expect_set_edns_ecs = "2001:db8::/48",
            .expect_set_rdata_addr = "9.9.9.9",
            .expect_set_rdata_ttl = 60,
            .response_phase = true,
        },
    };

    // 表驱动矩阵：集中覆盖 set/remove 组合语义，避免后续回归时遗漏。
    for (cases) |case| {
        var parsed = try loadFixtureConfig(allocator, case.content);
        defer parsed.deinit();

        const rule = parsed.value.rules[0];
        const actions = if (case.response_phase)
            rule.response.?[0].actions
        else
            rule.request.?[0].actions;
        try std.testing.expectEqual(@as(usize, 2), actions.len);
        try std.testing.expect(actions[0] == .modify);

        const modify = actions[0].modify;

        if (case.expect_set_edns_ecs) |expected_cidr| {
            try std.testing.expect(modify.set != null);
            try std.testing.expect(modify.set.?.edns != null);
            try std.testing.expect(modify.set.?.edns.?.ecs != null);
            try std.testing.expectEqualStrings(expected_cidr, modify.set.?.edns.?.ecs.?);
        }

        if (case.expect_set_rdata_addr) |expected_addr| {
            try std.testing.expect(modify.set != null);
            try std.testing.expect(modify.set.?.rdata != null);
            try std.testing.expect(modify.set.?.rdata.?.addr != null);
            try std.testing.expectEqual(@as(usize, 1), modify.set.?.rdata.?.addr.?.len);
            try std.testing.expectEqualStrings(expected_addr, modify.set.?.rdata.?.addr.?[0]);
        }

        if (case.expect_set_rdata_ttl) |expected_ttl| {
            try std.testing.expect(modify.set != null);
            try std.testing.expect(modify.set.?.rdata != null);
            try std.testing.expectEqual(@as(?u32, expected_ttl), modify.set.?.rdata.?.ttl);
        }

        if (case.expect_remove_edns_ecs) {
            try std.testing.expect(modify.remove != null);
            try std.testing.expect(modify.remove.?.edns_ecs);
        }
    }
}

test "config.loader: modify action matrix rejects invalid remove path inputs" {
    const allocator = std.testing.allocator;

    const cases = [_]ErrorCase{
        .{
            .name = "remove is not array",
            .content = @embedFile("fixtures/modify_matrix/invalid_remove_not_array.json"),
            .expected_error = error.InvalidModifyRemove,
        },
        .{
            .name = "remove empty array",
            .content = @embedFile("fixtures/modify_matrix/invalid_remove_empty_array.json"),
            .expected_error = error.EmptyModifyRemove,
        },
        .{
            .name = "remove contains non string item",
            .content = @embedFile("fixtures/modify_matrix/invalid_remove_non_string_item.json"),
            .expected_error = error.InvalidModifyRemovePath,
        },
        .{
            .name = "remove contains unknown path",
            .content = @embedFile("fixtures/modify_matrix/invalid_remove_unknown_path.json"),
            .expected_error = error.InvalidModifyRemovePath,
        },
        .{
            .name = "remove contains duplicate path",
            .content = @embedFile("fixtures/modify_matrix/invalid_remove_duplicate_path.json"),
            .expected_error = error.DuplicateModifyRemovePath,
        },
        .{
            .name = "set and remove same field conflict",
            .content = @embedFile("fixtures/modify_matrix/invalid_set_remove_conflict.json"),
            .expected_error = error.ModifyConflict,
        },
        .{
            .name = "set edns ecs cannot be null",
            .content = @embedFile("fixtures/modify_matrix/invalid_set_edns_ecs_null.json"),
            .expected_error = error.InvalidEcsModify,
        },
        .{
            .name = "set cannot be empty object",
            .content = @embedFile("fixtures/modify_matrix/invalid_set_empty_object.json"),
            .expected_error = error.EmptyModifySet,
        },
    };

    for (cases) |case| {
        const loaded = loadFixtureConfig(allocator, case.content);
        if (loaded) |parsed| {
            var parsed_owned = parsed;
            parsed_owned.deinit();
            return error.TestExpectedError;
        } else |err| {
            try std.testing.expectEqual(case.expected_error, err);
        }
    }
}
