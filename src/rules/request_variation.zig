// Compiles request inputs that must scope the rule-bypassing Packet Cache.

const config = @import("../config/mod.zig").types;

pub const Plan = struct {
    vary_by_source: bool = false,
};

const Dependencies = struct {
    source: bool = false,
    time: bool = false,
};

pub fn compile(rules: []const config.Rule) Plan {
    var dependencies: Dependencies = .{};
    for (rules) |rule| {
        const requests = rule.request orelse continue;
        for (requests) |request| visit(&dependencies, request.match);
    }
    return .{ .vary_by_source = dependencies.source };
}

pub fn containsTimeRange(match: config.RequestMatch) bool {
    var dependencies: Dependencies = .{};
    visit(&dependencies, match);
    return dependencies.time;
}

fn visit(dependencies: *Dependencies, match: config.RequestMatch) void {
    switch (match) {
        .source_addr => dependencies.source = true,
        .time_range => dependencies.time = true,
        .@"and", .@"or" => |children| for (children) |child| visit(dependencies, child),
        .not => |child| visit(dependencies, child.*),
        else => {},
    }
}
