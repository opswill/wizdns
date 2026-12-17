// src/outbound/dns_client/async_driver.zig - 出站 DNS client 异步接口

const std = @import("std");
pub const ResponseBody = @import("../../runtime/response_body.zig").ResponseBody;
const platform = @import("../../platform/mod.zig");
const compat_socket = platform.compat.socket;

pub const QueryToken = u64;

pub const QueryRequest = struct {
    token: QueryToken,
    request_id: [8]u8,
    dns_query: []const u8,
    deadline_ns: u64,
};

/// Mutable storage allocated by the owning driver's allocator. On submitOwned
/// success an empty dns_query means transfer; otherwise the lane retains it
/// through the borrowed submission's terminal. Errors always preserve storage.
pub const OwnedQueryRequest = struct {
    token: QueryToken,
    request_id: [8]u8,
    dns_query: []u8,
    deadline_ns: u64,

    pub fn borrow(self: OwnedQueryRequest) QueryRequest {
        return .{ .token = self.token, .request_id = self.request_id, .dns_query = self.dns_query, .deadline_ns = self.deadline_ns };
    }
};

pub const QueryResponse = struct {
    token: QueryToken,
    // Completion consumers own this body; move when transferring, deinit when discarding.
    body: ResponseBody = .empty,
    validated: ?@import("../../wire/dns/response_validation.zig").ValidatedResponse = null,
    drop: bool = false,
    err: ?anyerror = null,
    failure_origin: enum { local, remote } = .remote,
};

pub const DriverInterest = packed struct(u8) {
    read: bool = false,
    write: bool = false,
    _reserved: u6 = 0,

    /// Zig 0.16 允许 packed struct 直接作为 switch prong；
    /// 这里按 backing integer 的零值判断是否还有待处理的 I/O 兴趣。
    pub fn hasAny(self: DriverInterest) bool {
        return switch (self) {
            .{} => false,
            else => true,
        };
    }
};

/// Readiness keeps the primary socket separate from an auxiliary read/error source.
/// An auxiliary event requires a drive even when the primary has no data interest.
pub const DriverReady = struct {
    readable: bool = false,
    writable: bool = false,
    /// Primary EOF/error, independent of data interest; protocols must inspect the transport.
    terminal: bool = false,
    auxiliary: bool = false,

    pub fn hasAny(self: DriverReady) bool {
        return self.readable or self.writable or self.terminal or self.auxiliary;
    }
};

pub const DriverFd = struct {
    fd: compat_socket.socket_t,
    /// Explicit data readiness; empty observes only poll terminal/error conditions.
    /// Immediate protocol work must progress on submit/control, not implicit writability.
    interest: DriverInterest,
    /// An additional read/error source, delivered only as DriverReady.auxiliary.
    /// The driver checks its control transport without treating the primary as readable.
    read_watch_fd: ?compat_socket.socket_t = null,
};

pub const DriverMetricsSnapshot = struct {
    confirmed_http1: bool = false,
    connection_reuse_total: u64 = 0,
    multiplexed_connection_active: bool = false,
    multiplexed_connection_ready: bool = false,
    multiplexed_peer_capacity_known: bool = false,
    multiplexed_peer_stream_capacity: usize = 0,
};

/// All operations, including observation and metrics, are serialized by the owner.
/// Cross-thread callers publish to RuntimeLane and read its published snapshots;
/// Construct before owner start; reset, drive and destruction run on the owner or after its join.
pub const AsyncDriver = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        bind_retirement: ?*const fn (*anyopaque, ?@import("../../runtime/socket_retirement.zig").Sink) void = null,
        submit: *const fn (ptr: *anyopaque, req: QueryRequest, allocator: std.mem.Allocator) anyerror!void,
        /// Optional ownership transfer for lanes that already own a mutable
        /// query buffer. Implementations consume req.dns_query only on success.
        submit_owned: ?*const fn (ptr: *anyopaque, req: OwnedQueryRequest, allocator: std.mem.Allocator) anyerror!void = null,
        cancel: *const fn (ptr: *anyopaque, token: QueryToken) void,
        next_deadline_ns: *const fn (ptr: *anyopaque) ?u64,
        poll_fd: *const fn (ptr: *anyopaque) ?DriverFd,
        /// Owner-only observation of a bounded continuation, independent of I/O and timers.
        has_work: ?*const fn (ptr: *anyopaque) bool = null,
        /// Drive callbacks report request outcomes only through out; poll_fd and
        /// next_deadline_ns describe external waits; has_work requests another owner turn.
        /// Both callbacks may append final results before returning an error.
        /// The caller must consume those results before failing remaining requests.
        on_event: *const fn (ptr: *anyopaque, now_ns: u64, io_ready: DriverReady, allocator: std.mem.Allocator, out: *std.ArrayList(QueryResponse)) anyerror!void,
        on_timeout: *const fn (ptr: *anyopaque, now_ns: u64, allocator: std.mem.Allocator, out: *std.ArrayList(QueryResponse)) anyerror!void,
        metrics: *const fn (ptr: *anyopaque) DriverMetricsSnapshot,
        /// Discard outstanding requests and connections, retaining prepared protocol resources.
        reset: ?*const fn (ptr: *anyopaque) void = null,
        deinit: *const fn (ptr: *anyopaque) void,
    };

    /// Bind before the first submit/drive; clear only after owner retirement/detachment.
    /// Keep the context alive through driver destruction and all retirements.
    pub fn bindRetirement(self: AsyncDriver, sink: ?@import("../../runtime/socket_retirement.zig").Sink) !void {
        const bind = self.vtable.bind_retirement orelse return error.UnsupportedSocketRetirement;
        bind(self.ptr, sink);
    }

    pub fn submit(self: AsyncDriver, req: QueryRequest, allocator: std.mem.Allocator) !void {
        return self.vtable.submit(self.ptr, req, allocator);
    }

    pub fn submitOwned(self: AsyncDriver, req: *OwnedQueryRequest, allocator: std.mem.Allocator) !void {
        if (self.vtable.submit_owned) |submit_owned| {
            try submit_owned(self.ptr, req.*, allocator);
            req.dns_query = &.{};
        } else {
            try self.submit(req.borrow(), allocator);
        }
    }

    /// Owner-only; the caller retains responsibility for terminal delivery.
    pub fn reset(self: AsyncDriver) !void {
        const reset_fn = self.vtable.reset orelse return error.UnsupportedDriverReset;
        reset_fn(self.ptr);
    }

    pub fn cancel(self: AsyncDriver, token: QueryToken) void {
        self.vtable.cancel(self.ptr, token);
    }

    /// A true result requires a bounded onEvent turn even without socket readiness.
    pub fn hasWork(self: AsyncDriver) bool {
        return if (self.vtable.has_work) |has_work| has_work(self.ptr) else false;
    }

    pub fn nextDeadlineNs(self: AsyncDriver) ?u64 {
        return self.vtable.next_deadline_ns(self.ptr);
    }

    /// Observation only: never creates, closes, or retries a transport.
    pub fn pollFd(self: AsyncDriver) ?DriverFd {
        return self.vtable.poll_fd(self.ptr);
    }

    pub fn onEvent(
        self: AsyncDriver,
        now_ns: u64,
        io_ready: DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(QueryResponse),
    ) !void {
        return self.vtable.on_event(self.ptr, now_ns, io_ready, allocator, out);
    }

    pub fn onTimeout(
        self: AsyncDriver,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(QueryResponse),
    ) !void {
        return self.vtable.on_timeout(self.ptr, now_ns, allocator, out);
    }

    pub fn metrics(self: AsyncDriver) DriverMetricsSnapshot {
        return self.vtable.metrics(self.ptr);
    }

    pub fn deinit(self: AsyncDriver) void {
        self.vtable.deinit(self.ptr);
    }
};
