// Matches resource snapshots through their format-owned indexes.

const Resource = @import("../types.zig").Resource;
const platform = @import("../../platform/mod.zig");
const formats = @import("../format/mod.zig");
const sing_box_match = @import("../format/sing_box_match.zig");

const dns_resolve = platform.compat.dns_resolve;

pub fn matchDomain(manager: anytype, resource: *Resource, domain: []const u8, comptime normalized: bool) !bool {
    resource.mutex.lockSharedUncancelable(manager.io);
    defer resource.mutex.unlockShared(manager.io);
    const data = &(resource.data orelse return false);
    if (resource.status != .ready) return false;
    return switch (data.*) {
        .sing_box => if (normalized and domain.len <= @import("../../wire/dns/name.zig").MAX_PRESENTATION_BYTES and (domain.len == 0 or domain[domain.len - 1] != '.'))
            try sing_box_match.matchNormalized(data, domain)
        else
            try sing_box_match.match(data, domain),
        .zone_file => try formats.zone_file.match(data, domain),
        .hosts => formats.hosts.hasMatch(data, domain, null),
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
