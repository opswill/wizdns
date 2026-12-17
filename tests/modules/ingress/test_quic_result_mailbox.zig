// QUIC result reservations retain bodies and publisher lifetimes through terminal processing.
const std = @import("std");
const wizdns = @import("wizdns");
const shared = wizdns.internals.ingress.quic.result_mailbox;
const Mailbox = shared.Mailbox;
const ResponseBody = wizdns.runtime.response_body.ResponseBody;
const Waker = struct {
    pub fn wake(_: *@This()) !void {}
};

fn result(conn: *u8, body: *ResponseBody) shared.Result {
    return .{ .conn = conn, .stream_id = 7, .request_id = "QUICTEST".*, .outcome = .ok, .response_body = ResponseBody.moveFrom(body) };
}

test "QUIC mailbox: inline abandonment restores capacity and rejects old generation" {
    var mailbox = try Mailbox.init(std.testing.allocator, 1, 1);
    var waker: Waker = .{};
    defer {
        mailbox.requestStop(&waker) catch unreachable;
        mailbox.deinit();
    }
    var first = try mailbox.reserveReceiver();
    const old = first.ticket;
    first.deinit();
    try mailbox.abandon(old);
    var next = try mailbox.reserveReceiver();
    defer next.deinit();
    const ticket = next.ticket;
    try std.testing.expectEqual(old.slot, ticket.slot);
    try std.testing.expect(old.generation != ticket.generation);
    var conn: u8 = 0;
    var body: ResponseBody = .empty;
    try std.testing.expectEqual(.ignored, try mailbox.complete(old, result(&conn, &body), &waker));
    next.deinit();
    try mailbox.abandon(ticket);
}

test "QUIC mailbox: stop preserves admitted completion and body until owner release" {
    var mailbox = try Mailbox.init(std.testing.allocator, 1, 2);
    var waker: Waker = .{};
    defer mailbox.deinit();
    var receiver = try mailbox.reserveReceiver();
    defer receiver.deinit();
    var conn: u8 = 0;
    var body = ResponseBody.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "dns"));
    defer body.deinit();
    try mailbox.requestStop(&waker);
    try std.testing.expectError(error.Stopping, mailbox.reserveReceiver());
    try std.testing.expectEqual(.published, std.meta.activeTag(try receiver.complete(result(&conn, &body), &waker)));
    receiver.deinit();
    try std.testing.expectEqualStrings("", body.slice());
    var batch: [1]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 1), mailbox.drainTo(&batch));
    try std.testing.expectEqual(@as(usize, 1), mailbox.state().live);
    try std.testing.expectEqualStrings("dns", batch[0].payload.terminal.response_body.slice());
    batch[0].payload.terminal.response_body.deinit();
    try mailbox.release(batch[0].ticket);
    try std.testing.expectEqual(@as(usize, 0), mailbox.state().live);
}

test "QUIC mailbox: duplicate terminal retains caller body ownership" {
    var mailbox = try Mailbox.init(std.testing.allocator, 1, 3);
    var waker: Waker = .{};
    defer {
        mailbox.requestStop(&waker) catch unreachable;
        mailbox.deinit();
    }
    var receiver = try mailbox.reserveReceiver();
    defer receiver.deinit();
    var conn: u8 = 0;
    var empty: ResponseBody = .empty;
    _ = try receiver.complete(result(&conn, &empty), &waker);
    var body = ResponseBody.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "duplicate"));
    var duplicate = result(&conn, &body);
    defer duplicate.response_body.deinit();
    try std.testing.expectEqual(.ignored, try receiver.complete(duplicate, &waker));
    try std.testing.expectEqualStrings("duplicate", duplicate.response_body.slice());
    var batch: [1]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 1), mailbox.drainTo(&batch));
    try mailbox.release(batch[0].ticket);
}

test "QUIC mailbox: owner may consume terminal while publisher still finishing wake" {
    const BlockingWaker = struct {
        entered: std.Io.Event = .unset,
        leave: std.Io.Event = .unset,
        pub fn wake(self: *@This()) !void {
            self.entered.set(std.testing.io);
            self.leave.waitUncancelable(std.testing.io);
        }
    };
    const Producer = struct {
        receiver: Mailbox.Receiver,
        waker: *BlockingWaker,
        value: shared.Result,
        fn run(self: *@This()) void {
            defer self.receiver.deinit();
            _ = self.receiver.complete(self.value, self.waker) catch unreachable;
        }
    };
    var mailbox = try Mailbox.init(std.testing.allocator, 1, 4);
    var noop: Waker = .{};
    defer {
        mailbox.requestStop(&noop) catch unreachable;
        mailbox.deinit();
    }
    var waker: BlockingWaker = .{};
    var conn: u8 = 0;
    var body = ResponseBody.allocatorOwned(std.testing.allocator, try std.testing.allocator.dupe(u8, "published"));
    defer body.deinit();
    var producer: Producer = .{ .receiver = try mailbox.reserveReceiver(), .waker = &waker, .value = result(&conn, &body) };
    defer producer.receiver.deinit();
    const thread = std.Thread.spawn(.{}, Producer.run, .{&producer}) catch |err| {
        producer.value.response_body.deinit();
        const ticket = producer.receiver.ticket;
        producer.receiver.deinit();
        mailbox.abandon(ticket) catch unreachable;
        return err;
    };
    defer {
        waker.leave.set(std.testing.io);
        thread.join();
    }
    try waker.entered.waitTimeout(std.testing.io, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
    var batch: [1]Mailbox.Message = undefined;
    try std.testing.expectEqual(@as(usize, 1), mailbox.drainTo(&batch));
    batch[0].payload.terminal.response_body.deinit();
    try mailbox.release(batch[0].ticket);
    try std.testing.expectEqual(@as(usize, 0), mailbox.state().live);
    try std.testing.expectEqual(@as(usize, 1), mailbox.publishers.users());
}
