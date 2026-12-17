// Finds WizDNS integer metric samples with exact metric names and encoded labels.
const std = @import("std");

fn hasLabel(labels: []const u8, expected: []const u8) bool {
    if (expected.len == 0) return false;
    var start: usize = 0;
    var quoted = false;
    var escaped = false;
    var found = false;
    for (labels, 0..) |byte, index| {
        if (escaped) {
            escaped = false;
            continue;
        }
        if (quoted and byte == '\\') {
            escaped = true;
            continue;
        }
        if (byte == '"') quoted = !quoted;
        if (byte == ',' and !quoted) {
            found = found or std.mem.eql(u8, std.mem.trim(u8, labels[start..index], " \t"), expected);
            start = index + 1;
        }
    }
    return !quoted and !escaped and (found or std.mem.eql(u8, std.mem.trim(u8, labels[start..], " \t"), expected));
}

pub fn findPrometheusMetricValue(body: []const u8, metric_name: []const u8, expected_label: ?[]const u8) ?u64 {
    var lines = std.mem.splitScalar(u8, body, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        if (!std.mem.startsWith(u8, line, metric_name)) continue;
        if (line.len == metric_name.len) continue;
        var sample = line[metric_name.len..];
        if (sample[0] == '{') {
            const end = std.mem.lastIndexOfScalar(u8, sample, '}') orelse continue;
            if (expected_label) |label| {
                if (!hasLabel(sample[1..end], label)) continue;
            }
            sample = sample[end + 1 ..];
        } else if (expected_label != null) continue;
        if (sample.len == 0 or (sample[0] != ' ' and sample[0] != '\t')) continue;
        return std.fmt.parseInt(u64, std.mem.trim(u8, sample, " \t"), 10) catch null;
    }
    return null;
}
