// Listener-local UDP query owners with shared bounded ingress and completion storage.
const std = @import("std");
const platform = @import("../../platform/mod.zig");
const mailbox = @import("../../runtime/owner_mailbox.zig");
const owner_loop = @import("../../runtime/owner_loop.zig");
const threading = @import("../../runtime/threading.zig");
const datagram_pool = @import("../../runtime/listener/datagram_pool.zig");
const Runtime = @import("../../runtime/listener/datagram_runtime.zig").Runtime;
const ResponseBody = @import("../../runtime/response_body.zig").ResponseBody;
const query = @import("../../query/mod.zig");
const operation = @import("../../query/operation.zig");
const upstream = @import("../../upstream/async_operation.zig");
const query_result = @import("../../runtime/listener/query_result.zig");
const ReceiveNotifications = @import("../../runtime/listener/datagram_socket.zig").ReceiveNotifications;
const logger = @import("../../observability/logger.zig");

const socket = platform.compat.socket;
const SCOPE = "listener.udp";
pub const Loop = owner_loop.OwnerLoop(platform.compat.events.Backend, void);
pub const packet_capacity = @import("response_queue.zig").packet_capacity;

pub const Packet = struct {
    next: ?*Packet = null,
    active_next: ?*Packet = null,
    active_prev: ?*Packet = null,
    active: bool = false,
    udp_payload_size: u16 = 512,
    len: usize = 0,
    client_addr: socket.sockaddr_storage = undefined,
    client_len: socket.socklen_t = 0,
    request_id: [8]u8 = undefined,
    owner: *Owner = undefined,
    operation: operation.Operation = operation.Operation.init(),
    receiver: ?Completions.Receiver = null,
    response: ResponseBody = .empty,
    bytes: [packet_capacity]u8 = undefined,

    pub fn slice(self: *const Packet) []const u8 {
        return self.bytes[0..self.len];
    }
};
pub const Pool = datagram_pool.SingleConsumerFreeListPool(Packet, "next");
pub const Packets = @import("../../runtime/shared_queue.zig").Queue(*Packet);
const Completion = struct { packet: *Packet, generation: u64, completion: upstream.UpstreamCompletion };
pub const Completions = mailbox.Mailbox(noreturn, noreturn, Completion, void);

pub const Owner = struct {
    runtime: *Runtime,
    dispatcher: *query.Dispatcher,
    listener_name: []const u8,
    id: usize,
    incoming: Packets,
    completions: Completions,
    output: *Packets,
    finished: [64]*Packet = undefined,
    finished_count: usize = 0,
    socket_owner: *Loop,
    loop: ?Loop = null,
    waker: *Loop,
    incoming_notification: ReceiveNotifications.Target,
    thread: ?std.Thread = null,
    stopping: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),
    active: ?*Packet = null,
    requests: usize = 0,
    canceled: bool = false,

    pub fn init(self: *Owner, runtime: *Runtime, dispatcher: *query.Dispatcher, name: []const u8, id: usize, incoming: *Packets.Storage, completions: *Completions.Storage, output: *Packets, socket_owner: *Loop, notifications: *ReceiveNotifications, threaded: bool) !void {
        self.* = .{
            .runtime = runtime,
            .dispatcher = dispatcher,
            .listener_name = name,
            .id = id,
            .incoming = Packets.init(incoming),
            .completions = try Completions.initShared(completions, try mailbox.nextIncarnation()),
            .output = output,
            .socket_owner = socket_owner,
            .waker = socket_owner,
            .incoming_notification = undefined,
        };
        errdefer {
            self.completions.requestStop(socket_owner) catch platform.compat.process.terminateFailure();
            self.incoming.deinit();
            self.completions.deinit();
        }
        if (threaded) {
            self.loop = try Loop.init(runtime.allocator, 1, 1);
            self.loop.?.attachWaitMetrics(&runtime.runtime_metrics.wait);
            self.waker = &self.loop.?;
        }
        self.incoming_notification = .{ .queue = notifications, .waker = self.waker };
    }

    pub fn start(self: *Owner) !void {
        if (self.loop != null) self.thread = try threading.spawn(run, .{self});
    }

    pub fn requestStop(self: *Owner) void {
        self.stopping.store(true, .seq_cst);
        self.waker.wake() catch platform.compat.process.terminateFailure();
    }

    /// The socket owner consumes output concurrently until every worker has finished.
    pub fn deinit(self: *Owner) void {
        std.debug.assert(!self.incoming_notification.queued);
        self.requestStop();
        if (self.thread) |thread| thread.join() else {
            std.debug.assert(self.active == null and self.incoming.len() == 0);
        }
        self.incoming.deinit();
        if (!self.completions.state().stopping) self.completions.requestStop(self.waker) catch platform.compat.process.terminateFailure();
        self.completions.deinit();
        if (self.loop) |*loop| loop.deinit();
    }

    fn run(self: *Owner) void {
        var diagnostics: @import("../../observability/event_backend.zig").Tracker = .{};
        _ = diagnostics.report(SCOPE, "UDP-query", self.id, self.waker.backend.info());
        defer _ = diagnostics.report(SCOPE, "UDP-query", self.id, self.waker.backend.info());
        while (!self.done.load(.seq_cst)) {
            self.process();
            if (self.done.load(.seq_cst)) break;
            const pending = self.incoming.len() != 0 or self.completions.hasPending();
            _ = self.waker.wait(if (pending) 0 else -1) catch platform.compat.process.terminateFailure();
            _ = diagnostics.report(SCOPE, "UDP-query", self.id, self.waker.backend.info());
            while (self.waker.nextReady()) |_| unreachable;
        }
    }

    /// Process a batch of admitted packets directly on the owning thread (used inline when W=1).
    pub fn processReceivedBatch(self: *Owner, packets: []const *Packet) void {
        if (self.done.load(.seq_cst)) return;
        for (packets) |packet| {
            packet.owner = self;
            packet.operation = operation.Operation.init();
            packet.response = .empty;
            packet.receiver = null;
            packet.active = false;
            if (self.stopping.load(.seq_cst)) {
                self.finish(packet);
                continue;
            }
            self.requests += 1;
            const step = packet.operation.startForwardOnly(.{
                .dispatcher = self.dispatcher,
                .target = self.dispatcher.upstream,
                .query_packet = packet.slice(),
                .udp_payload_size = &packet.udp_payload_size,
                .request_id = packet.request_id,
                .listener_name = self.listener_name,
                .source_addr = .{ .storage = packet.client_addr, .len = packet.client_len },
                .allocator = self.runtime.allocator,
                .completion_ctx = packet,
                .completion_fn = complete,
            }) catch |err| {
                self.fail(packet, err);
                self.finish(packet);
                continue;
            };
            self.apply(packet, step);
        }
    }

    /// Inline W=1 fast path: consume locally finished packets without locking the shared output queue.
    pub fn takeFinished(self: *Owner, out: *[64]*Packet) []*Packet {
        const count = self.finished_count;
        if (count == 0) return out[0..0];
        @memcpy(out[0..count], self.finished[0..count]);
        self.finished_count = 0;
        return out[0..count];
    }

    /// Also used inline by the socket owner when W=1.
    pub fn process(self: *Owner) void {
        if (self.done.load(.seq_cst)) return;
        if (self.loop != null or self.incoming.len() != 0) {
            var received: [64]*Packet = undefined;
            const count = self.incoming.drainTo(&received);
            if (count != 0) self.processReceivedBatch(received[0..count]);
        }
        if (self.completions.hasPending()) {
            var completed: [64]Completions.Message = undefined;
            for (completed[0..self.completions.drainTo(&completed)]) |message| {
                const event = message.payload.terminal;
                self.completions.release(message.ticket) catch platform.compat.process.terminateFailure();
                const step = event.packet.operation.resumeUpstream(event.generation, event.completion);
                self.apply(event.packet, step);
            }
        }
        if (self.loop != null) self.flushFinished();
        if (self.stopping.load(.seq_cst)) {
            if (!self.canceled) {
                self.canceled = true;
                var cursor = self.active;
                while (cursor) |packet| {
                    cursor = packet.active_next;
                    if (packet.operation.prepareCancel()) |cancel_in| {
                        var cancel = cancel_in;
                        cancel.cancel();
                    }
                }
            }
            if (self.active == null and self.incoming.len() == 0 and !self.completions.hasPending()) {
                self.completions.requestStop(self.waker) catch platform.compat.process.terminateFailure();
                _ = self.completions.publishers.close();
                self.completions.publishers.waitDrained();
                logger.info(SCOPE, "UDP owner 统计: owner={d} requests={d}", .{ self.id, self.requests });
                self.done.store(true, .seq_cst);
                self.socket_owner.wake() catch platform.compat.process.terminateFailure();
            }
        }
    }

    fn apply(self: *Owner, packet: *Packet, step_in: operation.StepResult) void {
        var step = step_in;
        defer step.deinit();
        switch (step) {
            .final_response => |*response| packet.response = ResponseBody.moveFrom(&response.body),
            .drop => {},
            .failed => |err| self.fail(packet, err),
            .pending_upstream => |pending| {
                if (self.stopping.load(.seq_cst)) {
                    self.finish(packet);
                    return;
                }
                self.submitUpstream(packet, pending) catch |err| {
                    self.fail(packet, err);
                    self.finish(packet);
                    return;
                };
                return;
            },
        }
        self.finish(packet);
    }

    fn submitUpstream(self: *Owner, packet: *Packet, pending: operation.PendingUpstream) !void {
        packet.receiver = try self.completions.reserveReceiver();
        errdefer {
            var receiver = packet.receiver.?;
            packet.receiver = null;
            const ticket = receiver.ticket;
            receiver.deinit();
            self.completions.abandon(ticket) catch platform.compat.process.terminateFailure();
        }
        if (!packet.active) {
            packet.active = true;
            packet.active_prev = null;
            packet.active_next = self.active;
            if (self.active) |head| head.active_prev = packet;
            self.active = packet;
        }
        try packet.operation.submitPendingUpstream(pending);
    }

    fn fail(self: *Owner, packet: *Packet, err: anyerror) void {
        logger.errWithId(SCOPE, &packet.request_id, "查询失败: protocol=udp owner={d} error={s}", .{ self.id, @errorName(err) });
        if (query_result.buildServfailResponse(self.runtime.allocator, packet.slice())) |result_in| {
            var result = result_in;
            packet.response = result.moveBody();
        }
    }

    fn finish(self: *Owner, packet: *Packet) void {
        if (packet.active) {
            if (packet.active_prev) |prev| prev.active_next = packet.active_next else self.active = packet.active_next;
            if (packet.active_next) |next| next.active_prev = packet.active_prev;
            packet.active = false;
        }
        packet.operation.deinit();
        self.runtime.finishInflightQuery();
        self.runtime.runtime_metrics.noteActiveDec();
        self.finished[self.finished_count] = packet;
        self.finished_count += 1;
        if (self.finished_count == self.finished.len) self.flushFinished();
    }

    fn flushFinished(self: *Owner) void {
        // Every queued response still owns a packet from the same bounded pool.
        const notify = self.output.pushBatch(self.finished[0..self.finished_count]) catch platform.compat.process.terminateFailure();
        self.finished_count = 0;
        if (notify and self.loop != null) self.socket_owner.wake() catch platform.compat.process.terminateFailure();
    }

    fn complete(raw: *anyopaque, generation: u64, completion: upstream.UpstreamCompletion) void {
        const packet: *Packet = @ptrCast(@alignCast(raw));
        const waker = packet.owner.waker;
        var receiver = packet.receiver.?;
        packet.receiver = null;
        defer receiver.deinit();
        const published = receiver.complete(.{ .packet = packet, .generation = generation, .completion = completion }, waker) catch platform.compat.process.terminateFailure();
        switch (published) {
            .published => |wake_error| if (wake_error != null) platform.compat.process.terminateFailure(),
            .ignored => {
                var discarded = completion;
                discarded.deinit();
            },
        }
    }
};
