// UDP owner-local request, send and deadline state borrows server-wide stable records and indexes.
const std = @import("std");
const async_driver = @import("../async_driver.zig");
const state = @import("state.zig");
const protocol = @import("../protocol.zig");
const packet = @import("../../../wire/dns/mod.zig");
const random = @import("../../../platform/mod.zig").compat.random;
const Request = state.RequestState;

pub const Requests = struct {
    allocator: std.mem.Allocator,
    storage: *state.Storage,
    owns_storage: bool,
    ids: state.Records,
    live_count: usize = 0,
    send_queue: @import("../../../runtime/intrusive_list.zig").List(Request, "send_link") = .{},
    deadlines: @import("../../../runtime/intrusive_deadline_queue.zig").Queue(Request) = .{},
    timeout_ns: u64,

    pub fn init(allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !Requests {
        if (config.udp_storage == null and (config.request_capacity == 0 or config.request_capacity > state.INTERNAL_ID_CAPACITY)) return error.InvalidCapacity;
        const storage = config.udp_storage orelse try state.Storage.create(allocator, config.request_capacity);
        return .{ .allocator = allocator, .storage = storage, .owns_storage = config.udp_storage == null, .ids = state.Records.initShared(&storage.records), .timeout_ns = @as(u64, config.timeout_ms) * std.time.ns_per_ms };
    }

    pub fn deinit(self: *Requests) void {
        while (self.ids.head) |req| {
            const removed = self.removeRecord(req);
            if (removed.phase == .live) removed.query_allocator.free(removed.dns_query);
        }
        if (self.owns_storage) self.storage.destroy();
    }

    pub fn submit(self: *Requests, req: async_driver.QueryRequest) !void {
        const record = try self.ids.reserve();
        errdefer self.ids.releaseReserved(record);
        const id = try self.allocateId();
        const query = try self.allocator.dupe(u8, req.dns_query);
        errdefer self.allocator.free(query);
        try self.publish(record, id, req, query);
    }

    pub fn submitOwned(self: *Requests, req: async_driver.QueryRequest, query: []u8) !void {
        const record = try self.ids.reserve();
        errdefer self.ids.releaseReserved(record);
        const id = try self.allocateId();
        try self.publish(record, id, req, query);
    }

    fn publish(self: *Requests, record: *Request, id: u16, req: async_driver.QueryRequest, query: []u8) !void {
        const original_id = try packet.transaction_id.read(query);
        packet.transaction_id.writeAssumeCapacity(query, id);
        record.* = .{ .token = id, .query_token = req.token, .dns_query = query, .query_allocator = self.allocator, .original_id = original_id, .deadline_ns = req.deadline_ns, .expectation = packet.response_validation.queryExpectation(query) catch null };
        self.ids.register(record);
        self.storage.records.mutex.lockUncancelable(std.Options.debug_io);
        std.debug.assert(!self.storage.tokens.contains(.{ .owner = self, .token = req.token }));
        self.storage.tokens.putAssumeCapacityNoClobber(.{ .owner = self, .token = req.token }, record);
        self.storage.records.mutex.unlock(std.Options.debug_io);
        self.live_count += 1;
        self.send_queue.push(record);
        self.deadlines.upsert(record, req.deadline_ns, req.token);
    }

    pub fn findByToken(self: *Requests, token: async_driver.QueryToken) ?*Request {
        self.storage.records.mutex.lockUncancelable(std.Options.debug_io);
        defer self.storage.records.mutex.unlock(std.Options.debug_io);
        return self.storage.tokens.get(.{ .owner = self, .token = token });
    }

    pub fn findById(self: *Requests, id: u16) ?*Request {
        const req = self.ids.get(id) orelse return null;
        return if (req.phase == .live) req else null;
    }

    pub fn markSent(self: *Requests, req: *Request) void {
        self.send_queue.remove(req);
        req.sent = true;
    }

    pub fn cancel(self: *Requests, token: async_driver.QueryToken, now_ns: u64) void {
        const req = self.findByToken(token) orelse return;
        if (req.sent) {
            self.retire(req, @max(req.deadline_ns.?, now_ns +| self.timeout_ns));
        } else {
            const removed = self.removeRecord(req);
            removed.query_allocator.free(removed.dns_query);
        }
    }

    pub fn nextDeadline(self: *const Requests) ?u64 {
        return if (self.deadlines.peek()) |req| req.deadline_ns else null;
    }

    pub fn expire(self: *Requests, now_ns: u64, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) !void {
        while (self.deadlines.peek()) |req| {
            if (now_ns < req.deadline_ns.?) break;
            if (req.phase == .tombstone) {
                _ = self.removeRecord(req);
            } else try self.appendTimeout(req, now_ns, allocator, out);
        }
    }

    pub fn appendTimeout(self: *Requests, req: *Request, now_ns: u64, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) !void {
        try out.ensureUnusedCapacity(allocator, 1);
        const token = req.query_token;
        if (req.sent) {
            self.retire(req, now_ns +| self.timeout_ns);
        } else {
            const removed = self.removeRecord(req);
            removed.query_allocator.free(removed.dns_query);
        }
        out.appendAssumeCapacity(.{ .token = token, .err = error.Timeout });
    }

    pub fn failAll(self: *Requests, err: anyerror, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) !void {
        try out.ensureUnusedCapacity(allocator, self.live_count);
        while (self.ids.head) |req| {
            const removed = self.removeRecord(req);
            if (removed.phase == .live) {
                removed.query_allocator.free(removed.dns_query);
                out.appendAssumeCapacity(.{ .token = removed.query_token, .err = err });
            }
        }
    }

    pub fn removeRecord(self: *Requests, req: *Request) Request {
        self.deadlines.remove(req);
        if (req.phase == .live) {
            if (!req.sent) self.send_queue.remove(req);
            self.removeToken(req);
        }
        return self.ids.remove(req.token).?;
    }

    fn removeToken(self: *Requests, req: *Request) void {
        self.storage.records.mutex.lockUncancelable(std.Options.debug_io);
        _ = self.storage.tokens.swapRemove(.{ .owner = self, .token = req.query_token });
        self.storage.records.mutex.unlock(std.Options.debug_io);
        self.live_count -= 1;
    }

    fn retire(self: *Requests, req: *Request, deadline_ns: u64) void {
        self.removeToken(req);
        req.query_allocator.free(req.dns_query);
        req.dns_query = &.{};
        req.phase = .tombstone;
        req.deadline_ns = deadline_ns;
        self.deadlines.upsert(req, deadline_ns, req.token);
    }

    pub fn clearTombstones(self: *Requests) void {
        var next = self.ids.head;
        while (next) |req| {
            next = req.next;
            if (req.phase == .tombstone) _ = self.removeRecord(req);
        }
    }

    fn allocateId(self: *Requests) !u16 {
        if (self.ids.count >= state.INTERNAL_ID_CAPACITY) return error.UpstreamBusy;
        var bytes: [2]u8 = undefined;
        random.bytes(&bytes);
        var candidate: u16 = std.mem.readInt(u16, &bytes, .little);
        if (candidate == 0) candidate = 1;
        while (self.ids.get(candidate) != null) {
            candidate +%= 1;
            if (candidate == 0) candidate = 1;
        }
        return candidate;
    }
};
