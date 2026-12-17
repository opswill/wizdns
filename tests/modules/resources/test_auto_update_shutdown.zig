// Auto-update shutdown stops scheduling the remaining resource snapshot.
const std = @import("std");
const ti = @import("wizdns").internals;
const tmpdir = @import("../../support/core/tmpdir.zig");

const State = struct {
    stop: std.atomic.Value(bool) = .init(false),
    loads: usize = 0,
    stop_during_wait: bool,
    load_fails: bool,

    fn wait(ptr: *anyopaque, _: i32) bool {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        if (self.stop_during_wait) self.stop.store(true, .release);
        return false;
    }

    fn load(ptr: *anyopaque, _: *@import("wizdns").resources.types.Resource, _: bool) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        self.loads += 1;
        self.stop.store(true, .release);
        if (self.load_fails) return error.InvalidFormat;
    }
};

test "resource auto-update stops scheduling after shutdown during wait or load" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tmpdir.writeFile(tmp.dir(), "hosts", "192.0.2.1 example.test\n");
    const path = try tmp.pathAlloc(std.testing.allocator, "hosts");
    defer std.testing.allocator.free(path);

    var resources = std.StringHashMap(*@import("wizdns").resources.types.Resource).init(std.testing.allocator);
    defer {
        var iter = resources.valueIterator();
        while (iter.next()) |resource| resource.*.deinit();
        resources.deinit();
    }
    for ([_][]const u8{ "first", "second" }) |name| {
        const resource = try @import("wizdns").resources.types.Resource.init(std.testing.allocator, .{
            .name = name,
            .type = .local,
            .format = .hosts,
            .source = .{ .local = .{ .path = path, .auto_reload = true, .watch_interval = "1s" } },
        });
        errdefer resource.deinit();
        try resources.put(name, resource);
    }
    var mutex: std.Io.Mutex = .init;
    for ([_]State{
        .{ .stop_during_wait = true, .load_fails = false },
        .{ .stop_during_wait = false, .load_fails = false },
        .{ .stop_during_wait = false, .load_fails = true },
    }) |initial| {
        var state = initial;
        var iter = resources.valueIterator();
        while (iter.next()) |resource| resource.*.last_check = 0;
        ti.resources.auto_update.worker(.{
            .io = std.testing.io,
            .allocator = std.testing.allocator,
            .resources = &resources,
            .resources_mutex = &mutex,
            .stop_requested = &state.stop,
            .callback_ctx = &state,
            .waitForWakeOrTimeout = State.wait,
            .loadResource = State.load,
        });
        try std.testing.expectEqual(@as(usize, if (state.stop_during_wait) 0 else 1), state.loads);
    }
}
