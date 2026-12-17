// ingress/doh/request/types.zig - HTTP-version-neutral DoH request model.

const std = @import("std");

pub const HttpMethod = enum {
    get,
    post,
    other,

    pub fn fromSlice(method: []const u8) HttpMethod {
        if (std.mem.eql(u8, method, "GET")) return .get;
        if (std.mem.eql(u8, method, "POST")) return .post;
        return .other;
    }

    pub fn asSlice(self: HttpMethod) []const u8 {
        return switch (self) {
            .get => "GET",
            .post => "POST",
            .other => "OTHER",
        };
    }
};

pub const RequestProtocol = enum {
    http1,
    http2,
    http3,

    pub fn asSlice(self: RequestProtocol) []const u8 {
        return switch (self) {
            .http1 => "http1",
            .http2 => "http2",
            .http3 => "http3",
        };
    }
};

pub const DoHRequestView = struct {
    protocol: RequestProtocol,
    method: ?HttpMethod,
    path: ?[]const u8,
    content_type: ?[]const u8,
    body: []const u8,
};

pub const QueryOwnership = enum {
    borrowed,
    allocator_owned,
    transferred,
};

pub const PreparedQuery = struct {
    bytes: []const u8,
    ownership: QueryOwnership,

    pub fn deinit(self: PreparedQuery, allocator: std.mem.Allocator) void {
        if (self.ownership == .allocator_owned) {
            allocator.free(@constCast(self.bytes));
        }
    }

    pub fn markTransferred(self: *PreparedQuery) void {
        std.debug.assert(self.ownership == .allocator_owned);
        self.ownership = .transferred;
    }
};
