// upstream/mod.zig - upstream module exports
pub const ProtocolResolver = @import("resolver/resolver.zig").ProtocolResolver;
pub const OwnedQueryResponse = @import("resolver/response.zig").OwnedQueryResponse;
pub const Server = @import("server.zig").Server;
pub const Group = @import("group.zig").Group;
pub const Strategy = @import("strategy.zig").Strategy;
pub const Upstream = @import("upstream.zig").Upstream;
pub const async_operation = @import("async_operation.zig");
