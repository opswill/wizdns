// Shared stable TCP/DoT requests with owner-local pending, pipeline, completion and deadline links.
const std = @import("std");
const async_driver = @import("../async_driver.zig");
const framed_dns = @import("framed_dns.zig");
const protocol = @import("../protocol.zig");
const objects = @import("../request_objects.zig");
const validation = @import("../../../wire/dns/mod.zig").response_validation;
const Request = framed_dns.RequestContext;
const List = @import("../../../runtime/intrusive_list.zig").List(Request, "pending_link");

pub const Requests = struct {
    submit_allocator: std.mem.Allocator,
    objects: *objects.Storage,
    owns_objects: bool,
    pending: List = .{},
    inflight: List = .{},
    completed: List = .{},
    deadlines: @import("../../../runtime/intrusive_deadline_queue.zig").Queue(Request) = .{},

    pub fn init(allocator: std.mem.Allocator, config: protocol.ProtocolConfig) !Requests {
        return .{
            .submit_allocator = allocator,
            .objects = config.request_objects orelse try objects.Storage.create(allocator, config.request_capacity),
            .owns_objects = config.request_objects == null,
        };
    }

    pub fn deinit(self: *Requests) void {
        while (self.pending.pop()) |req| {
            self.deadlines.remove(req);
            self.release(req);
        }
        while (self.inflight.pop()) |req| {
            self.deadlines.remove(req);
            self.release(req);
        }
        while (self.completed.pop()) |req| self.release(req);
        if (self.owns_objects) self.objects.destroy();
    }

    pub fn enqueue(self: *Requests, token: async_driver.QueryToken, query: []const u8, deadline_ns: u64) !void {
        const req = try self.objects.acquire(.dns_stream);
        errdefer self.objects.release(.dns_stream, req);
        try req.setFramedQuery(self.objects.allocator, query);
        req.token = token;
        req.deadline_ns = deadline_ns;
        self.objects.bindObject(self, @bitCast(token), req);
        self.pending.push(req);
        self.deadlines.upsert(req, deadline_ns, token);
    }

    pub fn enqueueOwned(self: *Requests, token: async_driver.QueryToken, query: []u8, deadline_ns: u64) !void {
        try self.enqueue(token, query, deadline_ns);
        self.submit_allocator.free(query);
    }

    pub fn moveNext(self: *Requests) !bool {
        const req = self.pending.head orelse return false;
        if (req.framed_query.len < 4) return error.PacketTooShort;
        req.original_id = std.mem.readInt(u16, req.framed_query[2..4], .big);
        req.upstream_id = self.nextUpstreamId(@truncate(req.token));
        req.expectation = validation.queryExpectation(req.framed_query[2..]) catch null;
        if (req.expectation) |*expected| expected.id = req.upstream_id;
        std.mem.writeInt(u16, req.framed_query[2..4], req.upstream_id, .big);
        _ = self.pending.pop();
        req.stage = .inflight;
        self.inflight.push(req);
        return true;
    }

    pub fn cancel(self: *Requests, token: async_driver.QueryToken) void {
        const req = self.objects.getObject(.dns_stream, self, @bitCast(token)) orelse return;
        switch (req.stage) {
            .pending => {
                self.pending.remove(req);
                self.deadlines.remove(req);
                self.release(req);
            },
            // Keep sent requests in the pipeline until their response or connection failure.
            .inflight => req.canceled = true,
            .completed => {},
        }
    }

    pub fn nextDeadline(self: *const Requests) ?u64 {
        const req = self.deadlines.peek() orelse return null;
        return req.deadline_ns;
    }

    pub fn expire(self: *Requests, now_ns: u64) bool {
        while (self.deadlines.peek()) |req| {
            if (now_ns < req.deadline_ns) break;
            if (req.stage == .inflight) return true;
            self.pending.remove(req);
            self.finish(req, error.Timeout);
        }
        return false;
    }

    pub fn failAll(self: *Requests, err: anyerror) void {
        while (self.inflight.pop()) |req| self.finish(req, err);
        while (self.pending.pop()) |req| self.finish(req, err);
    }

    pub fn completeResponse(self: *Requests) !void {
        const front = self.inflight.head orelse return error.InvalidDnsResponse;
        const body = front.response orelse return error.InvalidDnsResponse;
        if (body.len < 2) return error.InvalidUpstreamResponse;
        const response_id = std.mem.readInt(u16, body[0..2], .big);
        var next = self.inflight.head;
        const req = while (next) |req| : (next = req.pending_link.next) {
            if (req.upstream_id == response_id) break req;
        } else return error.InvalidUpstreamResponse;
        var expectation = req.expectation orelse return error.InvalidUpstreamResponse;
        const inspection = validation.inspect(body, expectation) catch return error.InvalidUpstreamResponse;
        front.response = null;
        front.response_off = 0;
        front.response_len_read = 0;
        if (!req.canceled) {
            std.mem.writeInt(u16, body[0..2], req.original_id, .big);
            expectation.id = req.original_id;
            req.completion = .{
                .token = req.token,
                .body = async_driver.ResponseBody.allocatorOwned(self.objects.allocator, body),
                .validated = .{ .packet = body, .expectation = expectation, .effective_rcode = inspection.effective_rcode, .layout = inspection.layout },
            };
        } else self.objects.allocator.free(body);
        self.inflight.remove(req);
        self.finish(req, null);
    }

    pub fn drain(self: *Requests, allocator: std.mem.Allocator, out: *std.ArrayList(async_driver.QueryResponse)) !void {
        try out.ensureUnusedCapacity(allocator, self.completed.len);
        while (self.completed.pop()) |req| {
            var response = req.completion;
            response.body = async_driver.ResponseBody.moveFrom(&req.completion.body);
            out.appendAssumeCapacity(response);
            self.release(req);
        }
    }

    fn finish(self: *Requests, req: *Request, err: ?anyerror) void {
        self.deadlines.remove(req);
        if (req.framed_query_buf.capacity != 0) {
            req.framed_query_buf.clearRetainingCapacity();
        } else if (req.framed_query.len != 0) {
            self.objects.allocator.free(req.framed_query);
        }
        req.framed_query = &.{};
        if (req.response) |body| self.objects.allocator.free(body);
        req.response = null;
        if (req.canceled) return self.release(req);
        req.completion.token = req.token;
        req.completion.err = err;
        req.stage = .completed;
        self.completed.push(req);
    }

    fn release(self: *Requests, req: *Request) void {
        self.objects.unbindObject(self, @bitCast(req.token));
        self.objects.release(.dns_stream, req);
    }

    fn nextUpstreamId(self: *Requests, seed: u16) u16 {
        var candidate = seed;
        next_candidate: while (true) : (candidate +%= 1) {
            var next = self.inflight.head;
            while (next) |req| : (next = req.pending_link.next) {
                if (req.upstream_id == candidate) continue :next_candidate;
            }
            return candidate;
        }
    }
};
