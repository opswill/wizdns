// upstream/upstream.zig - unified upstream target dispatch
const std = @import("std");

const logger = @import("../observability/logger.zig");
const async_operation = @import("async_operation.zig");
const Server = @import("server.zig").Server;
const Group = @import("group.zig").Group;

const SCOPE = "upstream.resolve";

pub const Upstream = union(enum) {
    server: *Server,
    group: *Group,

    pub fn getName(self: Upstream) []const u8 {
        return switch (self) {
            .server => |s| s.name,
            .group => |g| g.name,
        };
    }

    pub fn deinit(self: Upstream, allocator: std.mem.Allocator) void {
        switch (self) {
            .server => |s| {
                s.deinit();
                allocator.destroy(s);
            },
            .group => |g| {
                g.deinit();
                allocator.destroy(g);
            },
        }
    }

    pub fn submitAsync(self: Upstream, req: async_operation.AsyncSubmitRequest) !async_operation.AsyncOperation {
        return switch (self) {
            .server => |s| {
                if (logger.wouldLog(.debug)) {
                    logger.debugWithId(SCOPE, &req.request_id, "Dispatching async query to server: server={s} domain={s} qtype={d}", .{ s.name, req.name, req.qtype });
                }
                return s.submitAsync(req);
            },
            .group => |g| {
                if (logger.wouldLog(.debug)) {
                    logger.debugWithId(SCOPE, &req.request_id, "Dispatching async query to group: group={s} domain={s} qtype={d}", .{ g.name, req.name, req.qtype });
                }
                return g.submitAsync(req);
            },
        };
    }
};
