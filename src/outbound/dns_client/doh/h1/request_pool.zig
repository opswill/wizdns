// src/outbound/dns_client/doh/h1/request_pool.zig - DoH/1 request queue and pool management.

const doh1_request_context = @import("request_context.zig");

const RequestContext = doh1_request_context.RequestContext;

pub fn discardOutstanding(self: anytype) void {
    if (self.active_request) |req| {
        self.objects.discard(.doh1, req);
        self.active_request = null;
    }
    while (self.pending_requests.pop()) |req| self.objects.discard(.doh1, req);
    while (self.ready_requests.pop()) |req| {
        self.objects.discard(.doh1, req);
    }
}

pub fn acquire(self: anytype) !*RequestContext {
    return self.objects.acquire(.doh1);
}

pub fn release(self: anytype, req: *RequestContext) void {
    self.objects.release(.doh1, req);
}

pub fn markReady(self: anytype, req: *RequestContext) void {
    if (req.reaped) return;
    self.ready_requests.push(req);
    req.reaped = true;
}

pub fn markFailed(self: anytype, req: *RequestContext, err: anyerror) void {
    req.failed = err;
    markReady(self, req);
}

pub fn failActiveAndPending(self: anytype, err: anyerror) void {
    if (self.active_request) |req| {
        markFailed(self, req, err);
        self.active_request = null;
    }
    while (self.pending_requests.pop()) |req| markFailed(self, req, err);
}
