// Native and poll owner deadlines use only stable object records after initialization.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const owner = wizdns.runtime.owner_loop;
const PollBackend = compat.events.EventBackend(wizdns.internals.platform.events_poll.Native);

test "owner: full deadline population reschedules and retires generations without allocation" {
    inline for (.{ compat.events.Backend, PollBackend }) |Backend| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var loop = try owner.OwnerLoop(Backend, void).init(failing.allocator(), 64, 1);
        defer loop.deinit();
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        var objects: [64]owner.ObjectId = undefined;
        const future = std.math.maxInt(u64) - 1;
        for (&objects) |*object| {
            object.* = try loop.createObject();
            try loop.setDeadline(object.*, future);
        }
        for (0..objects.len) |turn| {
            const id = objects[(turn * 17) % objects.len];
            try loop.setDeadline(id, 0);
            _ = try loop.wait(0);
            const ready = loop.nextReady().?;
            try std.testing.expectEqual(id, ready.id);
            try std.testing.expect(ready.reasons.timer);
            try std.testing.expect(loop.nextReady() == null);
            try loop.setDeadline(id, future);
        }
        const old = objects[17];
        try loop.setDeadline(old, 0);
        try loop.releaseObject(old);
        const replacement = try loop.createObject();
        try std.testing.expectEqual(old.slot, replacement.slot);
        try std.testing.expect(replacement.generation != old.generation);
        try std.testing.expectError(error.StaleObject, loop.setDeadline(old, 0));
        _ = try loop.wait(0);
        try std.testing.expect(loop.nextReady() == null);
        objects[17] = replacement;
        for (objects) |id| try loop.releaseObject(id);
        try std.testing.expectEqual(0, loop.deadlines.len());
        try std.testing.expect(!failing.has_induced_failure);
    }
}

const Payload = struct {
    body: wizdns.runtime.response_body.ResponseBody = .empty,
    address: ?*@This() = null,
    serial: usize = 0,
};

test "owner: payload bodies keep stable addresses through full scheduling and generation reuse" {
    inline for (.{ compat.events.Backend, PollBackend }) |Backend| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        var loop = try owner.OwnerLoop(Backend, Payload).init(failing.allocator(), 257, 1);
        defer loop.deinit();
        var objects: [257]owner.ObjectId = undefined;
        var initialized: usize = 0;
        defer for (objects[0..initialized]) |id| {
            const payload = &loop.payloads[id.slot];
            payload.body.deinit();
            payload.* = .{};
            loop.releaseObject(id) catch unreachable;
        };
        for (&objects, 0..) |*id, i| {
            id.* = try loop.createObject();
            const payload = &loop.payloads[id.slot];
            payload.* = .{ .address = payload, .serial = i };
            initialized += 1;
            payload.body = wizdns.runtime.response_body.ResponseBody.allocatorOwned(failing.allocator(), try failing.allocator().dupe(u8, "retained payload"));
            try loop.setDeadline(id.*, std.math.maxInt(u64) - 1);
        }
        failing.fail_index = failing.alloc_index;
        failing.resize_fail_index = failing.resize_index;
        for (0..objects.len) |i| {
            const id = objects[(i * 17) % objects.len];
            try loop.schedule(id, .{ .work = true });
            try loop.setDeadline(id, 0);
            _ = try loop.wait(0);
            const ready = loop.nextReady().?;
            try std.testing.expectEqual(id, ready.id);
            try std.testing.expect(ready.reasons.work and ready.reasons.timer);
            const payload = &loop.payloads[ready.id.slot];
            try std.testing.expect(payload.address == payload);
            try std.testing.expectEqual((i * 17) % objects.len, payload.serial);
            try std.testing.expectEqualSlices(u8, "retained payload", payload.body.slice());
            try std.testing.expect(loop.nextReady() == null);
        }
        for ([_]usize{ 0, 128, 256 }) |i| {
            const old = objects[i];
            const payload = &loop.payloads[old.slot];
            payload.body.deinit();
            payload.* = .{};
            try loop.releaseObject(old);
            objects[i] = try loop.createObject();
            const replacement = &loop.payloads[objects[i].slot];
            replacement.* = .{ .address = replacement, .serial = objects.len + i };
            try std.testing.expectEqual(old.slot, objects[i].slot);
            try std.testing.expect(replacement == payload);
            try std.testing.expect(objects[i].generation != old.generation);
            try std.testing.expectError(error.StaleObject, loop.schedule(old, .{ .work = true }));
            try loop.schedule(objects[i], .{ .work = true });
            try std.testing.expectEqual(objects[i], loop.nextReady().?.id);
            try std.testing.expect(replacement.body == .empty);
        }
        try std.testing.expect(!failing.has_induced_failure);
    }
}
