// Compiles request inputs that must scope the rule-bypassing Packet Cache.

const config = @import("../config/mod.zig").types;

pub const Plan = struct {
    vary_by_source: bool = false,
};

pub fn compile(rules: []const config.Rule) Plan {
    for (rules) |rule| {
        for (rule.request orelse continue) |*request| {
            if (usesSource(&request.match)) return .{ .vary_by_source = true };
        }
    }
    return .{};
}

fn usesSource(match: *const config.RequestMatch) bool {
    switch (match.*) {
        .source_addr => return true,
        .@"and", .@"or" => |children| for (children) |*child| {
            if (usesSource(child)) return true;
        },
        .not => |child| return usesSource(child),
        else => {},
    }
    return false;
}
