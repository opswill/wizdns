// Shared upstream drivers, servers and query fixtures.

const std = @import("std");
const wizdns = @import("wizdns");

pub const dns = wizdns.wire.dns;
pub const upstreams = wizdns.upstream;
const query = wizdns.query;
pub const dns_resolve = wizdns.platform.compat.dns_resolve;
const compat_time = wizdns.platform.compat.time;
pub const async_driver_mod = wizdns.internals.outbound.dns_client.async_driver;

pub const buildDnsQuery = @import("../../support/dns/dns_helpers.zig").buildDnsQuery;

pub fn parseRcode(packet: []const u8) !u4 {
    return (try dns.parseHeader(packet)).rcode;
}

pub const FakeAsyncDriver = struct {
    mode: Mode,
    rcode: u8 = 0,
    raw_body: []const u8 = &.{},
    delay_ns: u64 = 0,
    submit_count: usize = 0,
    active_counter: ?*std.atomic.Value(u32) = null,
    peak_counter: ?*std.atomic.Value(u32) = null,
    pending_token: ?async_driver_mod.QueryToken = null,
    pending_query: []const u8 = &.{},
    ready_at_ns: ?u64 = null,
    active_started: bool = false,

    pub const Mode = enum {
        ok,
        fail,
        raw,
    };

    fn submit(ptr: *anyopaque, req: async_driver_mod.QueryRequest, allocator: std.mem.Allocator) anyerror!void {
        _ = allocator;
        const self: *FakeAsyncDriver = @ptrCast(@alignCast(ptr));
        self.submit_count += 1;
        self.pending_token = req.token;
        self.pending_query = req.dns_query;
        self.ready_at_ns = compat_time.monotonicNs() + self.delay_ns;

        if (!self.active_started) {
            self.active_started = true;
            if (self.active_counter) |counter| {
                const active_now = counter.fetchAdd(1, .acq_rel) + 1;
                if (self.peak_counter) |peak| {
                    var seen = peak.load(.acquire);
                    while (active_now > seen) {
                        seen = peak.cmpxchgWeak(seen, active_now, .acq_rel, .acquire) orelse break;
                    }
                }
            }
        }
    }

    fn cancel(ptr: *anyopaque, token: async_driver_mod.QueryToken) void {
        const self: *FakeAsyncDriver = @ptrCast(@alignCast(ptr));
        if (self.pending_token == token) {
            self.pending_token = null;
            self.pending_query = &.{};
            self.ready_at_ns = null;
            if (self.active_started) {
                self.active_started = false;
                if (self.active_counter) |counter| {
                    _ = counter.fetchSub(1, .acq_rel);
                }
            }
        }
    }

    fn nextDeadlineNs(ptr: *anyopaque) ?u64 {
        const self: *FakeAsyncDriver = @ptrCast(@alignCast(ptr));
        return self.ready_at_ns;
    }

    fn pollFd(ptr: *anyopaque) ?async_driver_mod.DriverFd {
        _ = ptr;
        return null;
    }

    fn emit(self: *FakeAsyncDriver, allocator: std.mem.Allocator) ![]u8 {
        return switch (self.mode) {
            .ok => dns.buildRejectResponse(self.pending_query, self.rcode, allocator),
            .fail => error.FakeUpstreamFailed,
            .raw => allocator.dupe(u8, self.raw_body),
        };
    }

    fn onEvent(
        ptr: *anyopaque,
        now_ns: u64,
        _: async_driver_mod.DriverReady,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        const self: *FakeAsyncDriver = @ptrCast(@alignCast(ptr));
        const token = self.pending_token orelse return;
        if (self.ready_at_ns) |ready_at_ns| {
            if (now_ns < ready_at_ns) return;
        }
        self.pending_token = null;
        defer self.pending_query = &.{};

        self.ready_at_ns = null;
        if (self.active_started) {
            self.active_started = false;
            if (self.active_counter) |counter| {
                _ = counter.fetchSub(1, .acq_rel);
            }
        }

        switch (self.mode) {
            .fail => {
                try out.append(allocator, .{ .token = token, .body = .empty, .err = error.FakeUpstreamFailed });
            },
            else => {
                const body = try self.emit(allocator);
                errdefer allocator.free(body);
                try out.append(allocator, .{
                    .token = token,
                    .body = @import("wizdns").runtime.response_body.ResponseBody.allocatorOwned(allocator, body),
                });
            },
        }

        return;
    }

    fn onTimeout(
        ptr: *anyopaque,
        now_ns: u64,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(async_driver_mod.QueryResponse),
    ) anyerror!void {
        return onEvent(ptr, now_ns, .{}, allocator, out);
    }

    fn metrics(ptr: *anyopaque) async_driver_mod.DriverMetricsSnapshot {
        _ = ptr;
        return .{};
    }

    fn deinit(ptr: *anyopaque) void {
        _ = ptr;
    }

    const vtable = async_driver_mod.AsyncDriver.VTable{
        .submit = submit,
        .cancel = cancel,
        .next_deadline_ns = nextDeadlineNs,
        .poll_fd = pollFd,
        .on_event = onEvent,
        .on_timeout = onTimeout,
        .metrics = metrics,
        .deinit = deinit,
    };

    pub fn asDriver(self: *FakeAsyncDriver) async_driver_mod.AsyncDriver {
        return .{ .ptr = self, .vtable = &vtable };
    }
};

pub fn makeServer(name: []const u8, allocator: std.mem.Allocator, drivers: []async_driver_mod.AsyncDriver) upstreams.Server {
    return .{
        .name = name,
        .allocator = allocator,
        .resolver = .{
            .workers = 1,
            .name = name,
            .allocator = allocator,
            .async_drivers = drivers,
            .owns_async_drivers = false,
            .query_limit = wizdns.runtime.limits.DEFAULT_UPSTREAM_QUERY_CONCURRENCY,
            .protocol_type = .udp,
        },
    };
}

pub fn makeAsyncDispatcher(allocator: std.mem.Allocator, server: *upstreams.Server) !query.Dispatcher {
    try server.resolver.ensureRuntime();
    return .{
        .upstream = .{ .server = server },
        .refresh_queue = try query.RefreshQueue.init(std.testing.io, allocator, .{}),
        .allocator = allocator,
    };
}
