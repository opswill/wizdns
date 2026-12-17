// Broadcast stop to native owners while serializing subscription retirement with wake callbacks.
const std = @import("std");
const compat = @import("../platform/mod.zig").compat;

pub const Subscription = struct {
    source: ?*Source = null,
    next: ?*Subscription = null,
    context: *anyopaque = undefined,
    notify: *const fn (*anyopaque) void = undefined,
};

pub const Source = struct {
    mutex: std.Io.Mutex = .init,
    head: ?*Subscription = null,
    stopped: std.atomic.Value(bool) = .init(false),

    /// Subscription and context remain stable until unsubscribe returns. Callbacks only wake;
    /// they must not reenter this source or wait for the subscribing owner.
    pub fn subscribe(self: *Source, subscription: *Subscription, context: *anyopaque, notify: *const fn (*anyopaque) void) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        std.debug.assert(subscription.source == null);
        subscription.* = .{ .source = self, .next = self.head, .context = context, .notify = notify };
        self.head = subscription;
        if (self.stopped.load(.seq_cst)) notify(context);
    }

    /// Returning establishes that no callback can still access the retired context.
    pub fn unsubscribe(self: *Source, subscription: *Subscription) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        std.debug.assert(subscription.source == self);
        var link = &self.head;
        while (link.*) |current| {
            if (current == subscription) {
                link.* = current.next;
                subscription.* = .{};
                return;
            }
            link = &current.next;
        }
        unreachable;
    }

    pub fn isStopped(self: *const Source) bool {
        return self.stopped.load(.seq_cst);
    }

    pub fn stop(self: *Source) void {
        self.mutex.lockUncancelable(std.Options.debug_io);
        defer self.mutex.unlock(std.Options.debug_io);
        if (self.stopped.swap(true, .seq_cst)) return;
        var current = self.head;
        while (current) |subscription| {
            subscription.notify(subscription.context);
            current = subscription.next;
        }
    }

    /// All relay threads and subscribers must have retired before destruction.
    pub fn deinit(self: *Source) void {
        std.debug.assert(self.head == null);
        self.* = undefined;
    }
};

/// Borrows the process stop descriptor until the application joins this thread. Never drains
/// it: other listener acceptors need the same persistent, level-triggered stop indication.
pub fn runSignalRelay(source: *Source, stop_fd: compat.socket.socket_t) !void {
    var fds = [_]compat.poll.pollfd{.{ .fd = stop_fd, .events = @intCast(compat.poll.POLL.IN), .revents = 0 }};
    while (!compat.signal.shouldStop()) {
        _ = compat.poll.poll(&fds, -1) catch |err| {
            if (err == error.Interrupted) continue;
            return err;
        };
        if (compat.poll.hasError(fds[0].revents)) return error.StopNotificationFailed;
    }
    source.stop();
}
