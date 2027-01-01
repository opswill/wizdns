// Matches resource snapshots through their format-owned indexes.

const dns_name = @import("../../wire/dns/name.zig");
const Resource = @import("../types.zig").Resource;
const platform = @import("../../platform/mod.zig");
const sing_box_match = @import("../format/sing_box_match.zig");

const dns_resolve = platform.compat.dns_resolve;

pub fn matchDomain(manager: anytype, resource: *Resource, domain: []const u8, comptime normalized: bool) !bool {
    resource.mutex.lockSharedUncancelable(manager.io);
    defer resource.mutex.unlockShared(manager.io);
    const data = &(resource.data orelse return false);
    if (resource.status != .ready) return false;
    var buf: [dns_name.MAX_PRESENTATION_BYTES]u8 = undefined;
    const key = if (normalized) dns_name.withoutTrailingDot(domain) else try dns_name.normalizeLowerWithoutTrailingDotInto(domain, &buf);
    return switch (data.*) {
        .sing_box => try sing_box_match.matchNormalized(data, key),
        .zone_file => |*zone| zone.index.contains(key),
        .hosts => |*hosts| hosts.index.contains(key),
    };
}

pub fn matchIp(manager: anytype, resource: *Resource, ip: ?dns_resolve.IpBytes) bool {
    resource.mutex.lockSharedUncancelable(manager.io);
    defer resource.mutex.unlockShared(manager.io);
    const data = &(resource.data orelse return false);
    if (resource.status != .ready) return false;
    return switch (data.*) {
        .sing_box => sing_box_match.matchIp(data, ip),
        else => false,
    };
}
