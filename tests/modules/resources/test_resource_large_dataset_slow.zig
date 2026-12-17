// Resources resource large dataset slow tests.

const std = @import("std");
const ti = @import("wizdns").internals;
const tmpdir = @import("../../support/core/tmpdir.zig");

const resources_mod = @import("wizdns").resources;
const resource_formats = ti.resources.format;
const resource_types = resources_mod.types;
const dns_resolve = @import("wizdns").platform.compat.dns_resolve;
const compat_signal = @import("wizdns").platform.compat.signal;
const compat_time = @import("wizdns").platform.compat.time;

const sing_box_match_example = [_]u8{ 0x53, 0x52, 0x53, 0x01, 0x78, 0xDA, 0x63, 0x64, 0x64, 0x64, 0x62, 0x64, 0x64, 0x64, 0x60, 0x66, 0x64, 0x4F, 0xAD, 0x48, 0xCC, 0x2D, 0xC8, 0x49, 0xFD, 0xCF, 0xC0, 0xC0, 0x20, 0xFC, 0x9F, 0x91, 0x01, 0x00, 0x2F, 0xE5, 0x05, 0x12 };

fn makeHostsData(allocator: std.mem.Allocator, count: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    for (0..count) |idx| {
        const third_octet: usize = (idx / 250) % 200;
        const fourth_octet: usize = (idx % 250) + 1;
        const line = try allocator.print("10.0.{d}.{d} host-{d}.large.test\n", .{ third_octet, fourth_octet, idx });
        defer allocator.free(line);
        try out.appendSlice(allocator, line);
    }

    return try out.toOwnedSlice(allocator);
}

fn makeDomainListData(allocator: std.mem.Allocator, count: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    for (0..count) |idx| {
        const line = try allocator.print("domain-{d}.large.test\n", .{idx});
        defer allocator.free(line);
        try out.appendSlice(allocator, line);
    }

    return try out.toOwnedSlice(allocator);
}

fn makeAddrListData(allocator: std.mem.Allocator, count: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    for (0..count) |idx| {
        const line = try allocator.print("10.{d}.0.0/16\n", .{idx % 200});
        defer allocator.free(line);
        try out.appendSlice(allocator, line);
    }

    return try out.toOwnedSlice(allocator);
}

fn makeZoneFileData(allocator: std.mem.Allocator, count: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, "$ORIGIN zone.slow.test.\n$TTL 60\n@ IN SOA ns.zone.slow.test. hostmaster.zone.slow.test. 1 3600 600 86400 60\n@ IN NS ns.zone.slow.test.\nns IN A 192.0.2.53\n");
    for (0..count) |idx| {
        const line = try allocator.print("host{d} IN A 10.10.{d}.{d}\n", .{ idx, (idx / 250) % 200, (idx % 250) + 1 });
        defer allocator.free(line);
        try out.appendSlice(allocator, line);
    }

    return try out.toOwnedSlice(allocator);
}

fn makeAdguardData(allocator: std.mem.Allocator, count: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    for (0..count) |idx| {
        const line = try allocator.print("||ad-{d}.slow.test^\n", .{idx});
        defer allocator.free(line);
        try out.appendSlice(allocator, line);
    }

    return try out.toOwnedSlice(allocator);
}

fn lookupHostsIp(allocator: std.mem.Allocator, mgr: *resources_mod.ResourceManager, resource_name: []const u8, domain: []const u8) !?[]u8 {
    const resource = mgr.getResource(resource_name) orelse return null;
    resource.mutex.lockSharedUncancelable(std.testing.io);
    defer resource.mutex.unlockShared(std.testing.io);

    if (resource.status != .ready or resource.data == null) return null;
    const ips = (try resource_formats.hosts.lookupAll(&resource.data.?, domain, 1, allocator)) orelse return null;
    defer allocator.free(ips);
    if (ips.len == 0) return null;
    return try allocator.dupe(u8, ips[0]);
}

test "slow: resource manager loads large local datasets across all major formats" {
    const allocator = std.testing.allocator;

    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    const hosts_data = try makeHostsData(allocator, 320);
    defer allocator.free(hosts_data);
    const domains_data = try makeDomainListData(allocator, 320);
    defer allocator.free(domains_data);
    const addrs_data = try makeAddrListData(allocator, 160);
    defer allocator.free(addrs_data);
    const zone_data = try makeZoneFileData(allocator, 200);
    defer allocator.free(zone_data);
    const adguard_data = try makeAdguardData(allocator, 240);
    defer allocator.free(adguard_data);

    try tmpdir.writeFile(tmp.dir(), "large-hosts.txt", hosts_data);
    try tmpdir.writeFile(tmp.dir(), "large-domains.txt", domains_data);
    try tmpdir.writeFile(tmp.dir(), "large-addrs.txt", addrs_data);
    try tmpdir.writeFile(tmp.dir(), "large.zone", zone_data);
    try tmpdir.writeFile(tmp.dir(), "large-adguard.txt", adguard_data);
    try tmpdir.writeFile(tmp.dir(), "example.srs", sing_box_match_example[0..]);

    const hosts_path = try tmp.pathAlloc(allocator, "large-hosts.txt");
    defer allocator.free(hosts_path);
    const domains_path = try tmp.pathAlloc(allocator, "large-domains.txt");
    defer allocator.free(domains_path);
    const addrs_path = try tmp.pathAlloc(allocator, "large-addrs.txt");
    defer allocator.free(addrs_path);
    const zone_path = try tmp.pathAlloc(allocator, "large.zone");
    defer allocator.free(zone_path);
    const adguard_path = try tmp.pathAlloc(allocator, "large-adguard.txt");
    defer allocator.free(adguard_path);
    const srs_path = try tmp.pathAlloc(allocator, "example.srs");
    defer allocator.free(srs_path);

    var mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();

    try mgr.addResource(.{ .name = "hosts_large", .type = .local, .format = .hosts, .source = .{ .local = .{ .path = hosts_path } } });
    try mgr.addResource(.{ .name = "domains_large", .type = .local, .format = .domain_list, .source = .{ .local = .{ .path = domains_path } } });
    try mgr.addResource(.{ .name = "addrs_large", .type = .local, .format = .addr_list, .source = .{ .local = .{ .path = addrs_path } } });
    try mgr.addResource(.{ .name = "zone_large", .type = .local, .format = .zone_file, .source = .{ .local = .{ .path = zone_path } } });
    try mgr.addResource(.{ .name = "ads_large", .type = .local, .format = .adguard, .source = .{ .local = .{ .path = adguard_path } } });
    try mgr.addResource(.{ .name = "srs_large", .type = .local, .format = .sing_box, .source = .{ .local = .{ .path = srs_path } } });

    const snapshot = try mgr.snapshotMetrics(allocator);
    defer allocator.free(snapshot);
    try std.testing.expectEqual(@as(usize, 6), snapshot.len);
    for (snapshot) |item| {
        try std.testing.expectEqualStrings("ready", item.status);
        try std.testing.expect(item.entries > 0);
    }

    try std.testing.expect(try mgr.isDomainInResource("domains_large", "domain-42.large.test"));
    try std.testing.expect(try mgr.isDomainInResource("ads_large", "ad-42.slow.test"));
    try std.testing.expect(try mgr.isDomainInResource("srs_large", "example.com"));

    const addr = try dns_resolve.parseIpLiteral("10.42.1.1", 0);
    try std.testing.expect(mgr.isAddrInResource("addrs_large", addr));

    const host_ip = (try lookupHostsIp(allocator, &mgr, "hosts_large", "host-42.large.test")) orelse return error.TestExpectedHit;
    defer allocator.free(host_ip);
    try std.testing.expectEqualStrings("10.0.0.43", host_ip);

    const zone_resource = mgr.getResource("zone_large") orelse return error.ResourceNotFound;
    zone_resource.mutex.lockSharedUncancelable(std.testing.io);
    defer zone_resource.mutex.unlockShared(std.testing.io);
    const zone_records = (try resource_formats.zone_file.lookup(&zone_resource.data.?, "host42.zone.slow.test", 1, allocator)) orelse return error.TestExpectedHit;
    defer allocator.free(zone_records);
    try std.testing.expectEqual(@as(usize, 1), zone_records.len);
    try std.testing.expectEqual(resource_types.ZoneRecordType.A, zone_records[0].rtype);
    try std.testing.expectEqualSlices(u8, &.{ 10, 10, 0, 43 }, &zone_records[0].rdata.A);
}

test "resource.manager: local hosts auto_reload replaces the snapshot without restarting manager" {
    const allocator = std.testing.allocator;
    try compat_signal.init();
    defer compat_signal.deinit();

    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();

    try tmpdir.writeFile(tmp.dir(), "reload-hosts.txt", "1.1.1.1 reload.large.test\n");
    const hosts_path = try tmp.pathAlloc(allocator, "reload-hosts.txt");
    defer allocator.free(hosts_path);

    var mgr = try resources_mod.ResourceManager.init(std.testing.io, allocator, null);
    defer mgr.deinit();
    try mgr.addResource(.{
        .name = "reload_hosts",
        .type = .local,
        .format = .hosts,
        .source = .{ .local = .{ .path = hosts_path, .auto_reload = true, .watch_interval = "1s" } },
    });

    var update_thread = try mgr.startAutoUpdate();
    defer {
        mgr.requestStop();
        update_thread.join();
    }

    const first_ip = (try lookupHostsIp(allocator, &mgr, "reload_hosts", "reload.large.test")) orelse return error.TestExpectedHit;
    defer allocator.free(first_ip);
    try std.testing.expectEqualStrings("1.1.1.1", first_ip);

    const resource = mgr.getResource("reload_hosts") orelse return error.ResourceNotFound;
    resource.mutex.lockSharedUncancelable(std.testing.io);
    const previous_identity_opt = resource.last_source_identity;
    resource.mutex.unlockShared(std.testing.io);
    const previous_mtime = (previous_identity_opt orelse return error.TestExpectedMtime).mtime_ns;
    try tmpdir.writeFile(tmp.dir(), "reload-hosts.txt", "5.5.5.5 reload.large.test\n");
    {
        var changed_file = try tmp.dir().openFile(std.testing.io, "reload-hosts.txt", .{ .mode = .read_write });
        defer changed_file.close(std.testing.io);
        try changed_file.setTimestamps(std.testing.io, .{
            .modify_timestamp = .{ .new = std.Io.Timestamp.fromNanoseconds(@intCast(previous_mtime + std.time.ns_per_s)) },
        });
    }
    mgr.wakeup.trigger();

    const deadline_ns = compat_time.monotonicNs() + 8 * std.time.ns_per_s;
    while (compat_time.monotonicNs() < deadline_ns) {
        if (try lookupHostsIp(allocator, &mgr, "reload_hosts", "reload.large.test")) |updated_ip| {
            defer allocator.free(updated_ip);
            if (std.mem.eql(u8, updated_ip, "5.5.5.5")) {
                const snapshot = try mgr.snapshotMetrics(allocator);
                defer allocator.free(snapshot);
                try std.testing.expect(snapshot[0].updates_ok >= 2);
                return;
            }
        }
        compat_time.sleepNs(150 * std.time.ns_per_ms);
    }
    return error.Timeout;
}
