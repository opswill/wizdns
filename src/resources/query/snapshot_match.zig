// Matches resource snapshots through their format-owned indexes.

const platform = @import("../../platform/mod.zig");
const formats = @import("../format/mod.zig");
const sing_box_match = @import("../format/sing_box_match.zig");

const dns_resolve = platform.compat.dns_resolve;

pub fn isDomainInResource(manager: anytype, resource_name: []const u8, domain: []const u8) !bool {
    const resource = manager.getResource(resource_name) orelse return false;
    resource.mutex.lockSharedUncancelable(manager.io);
    defer resource.mutex.unlockShared(manager.io);
    const data = &(resource.data orelse return false);
    if (resource.status != .ready) return false;
    return switch (data.*) {
        .sing_box => try sing_box_match.match(data, domain),
        .zone_file => try formats.zone_file.match(data, domain),
        .hosts => formats.hosts.hasMatch(data, domain, null),
    };
}

pub fn isAddrInResource(manager: anytype, resource_name: []const u8, addr: dns_resolve.Address) bool {
    const resource = manager.getResource(resource_name) orelse return false;
    resource.mutex.lockSharedUncancelable(manager.io);
    defer resource.mutex.unlockShared(manager.io);
    const data = &(resource.data orelse return false);
    if (resource.status != .ready) return false;
    return switch (data.*) {
        .sing_box => sing_box_match.matchAddr(data, addr),
        else => false,
    };
}
