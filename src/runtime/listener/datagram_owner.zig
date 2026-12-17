// Native datagram owner waits and socket retirement shared by QUIC listeners.
const std = @import("std");
const compat = @import("../../platform/mod.zig").compat;
const owner_loop = @import("../owner_loop.zig");
const stop_source = @import("../stop_source.zig");
const WaitMetrics = @import("../wait_metrics.zig").WaitMetrics;
const BackendDiagnostics = @import("../../observability/event_backend.zig").Tracker;

pub const Outcome = struct {
    socket_readable: bool = false,
    socket_writable: bool = false,
    wakeup_readable: bool = false,
    timed_out: bool = false,
    stop_requested: bool = false,
};

pub const Owner = struct {
    loop: owner_loop.OwnerLoop(compat.events.Backend, void),
    object: owner_loop.ObjectId,
    watch: ?owner_loop.WatchId = null,
    stop: *stop_source.Source,
    diagnostics: BackendDiagnostics = .{},

    pub fn init(allocator: std.mem.Allocator, stop: *stop_source.Source, metrics: *WaitMetrics) !Owner {
        var loop = try owner_loop.OwnerLoop(compat.events.Backend, void).init(allocator, 1, 1);
        errdefer loop.deinit();
        const object = try loop.createObject();
        loop.attachWaitMetrics(metrics);
        return .{ .loop = loop, .object = object, .stop = stop };
    }

    /// Success transfers ownership; failure leaves the descriptor with the caller.
    pub fn adopt(self: *Owner, sock: compat.socket.socket_t) !void {
        if (self.watch != null) return error.InvalidOwnerState;
        self.watch = try self.loop.adoptSocket(self.object, sock);
    }

    /// Publishers and stop subscriptions must retire before this owner is destroyed.
    pub fn trigger(self: *Owner) void {
        self.loop.wake() catch compat.process.terminateFailure();
    }

    pub fn notify(raw: *anyopaque) void {
        const self: *Owner = @ptrCast(@alignCast(raw));
        self.trigger();
    }

    pub fn isStopped(self: *const Owner) bool {
        return self.stop.isStopped() or compat.signal.shouldStop();
    }

    pub fn wait(self: *Owner, want_read: bool, want_write: bool, timeout_ms: i32) !Outcome {
        const watch = self.watch orelse return error.InvalidOwnerState;
        try self.loop.setInterest(watch, .{ .read = want_read, .write = want_write, .terminal = false });
        self.logBackend();
        var outcome: Outcome = .{ .wakeup_readable = try self.loop.wait(if (want_read and self.isStopped()) 0 else timeout_ms) };
        self.logBackend();
        while (self.loop.nextReady()) |ready| {
            if (ready.reasons.work) {
                outcome.socket_readable = want_read;
                outcome.socket_writable = want_write;
            }
            while (try self.loop.nextWatchEvent(self.object)) |event| switch (event.result) {
                .detached => unreachable,
                .closed => return error.UnexpectedRetirement,
                .ready => |flags| {
                    if (flags.failed) {
                        // Connectionless UDP sockets receive transient EPOLLERR from ICMP errors;
                        // clear SO_ERROR and continue instead of aborting the listener.
                        if (self.loop.borrowSocket(watch)) |sock| {
                            _ = compat.socket.clearSocketError(sock);
                        } else |_| {}
                        outcome.socket_readable = want_read;
                    }
                    outcome.socket_readable = outcome.socket_readable or (want_read and flags.read);
                    outcome.socket_writable = outcome.socket_writable or flags.write;
                },
            };
        }
        outcome.stop_requested = self.isStopped();
        outcome.timed_out = !outcome.socket_readable and !outcome.socket_writable and !outcome.wakeup_readable;
        return outcome;
    }

    /// Physical close must follow backend retirement, including failed registration.
    pub fn deinit(self: *Owner) void {
        self.retire() catch compat.process.terminateFailure();
        self.loop.releaseObject(self.object) catch compat.process.terminateFailure();
        self.loop.deinit();
        self.* = undefined;
    }

    fn retire(self: *Owner) !void {
        const watch = self.watch orelse return;
        try self.loop.closeSocket(watch);
        while (true) {
            _ = try self.loop.wait(-1);
            while (self.loop.nextReady()) |_| {
                while (try self.loop.nextWatchEvent(self.object)) |event| {
                    if (event.result == .closed) {
                        self.watch = null;
                        return;
                    }
                }
            }
        }
    }

    fn logBackend(self: *Owner) void {
        _ = self.diagnostics.report("listener.quic", "QUIC-socket", 0, self.loop.backend.info());
    }
};
