// Nonblocking TLS connection to a real local listener.
const std = @import("std");
const runtime = @import("dns_client_runtime.zig");

pub const Connection = struct {
    context: runtime.tls_context.TLSContext,
    session: runtime.tls_context.TLSSession,

    pub fn init(port: u16, alpn: []const u8) !Connection {
        return initWithReceiveBuffer(port, alpn, null);
    }

    pub fn initWithReceiveBuffer(port: u16, alpn: []const u8, receive_bytes: ?usize) !Connection {
        const fd = try runtime.connectLoopbackTcp(port, 2000, receive_bytes);
        errdefer runtime.socket.close(fd);
        var context = try runtime.tls_context.TLSContext.init(std.testing.allocator, .{
            .insecure_skip_verify = true,
            .alpn_protocols = &.{alpn},
        }, false);
        errdefer context.deinit();
        var session = try runtime.tls_context.TLSSession.init(&context, fd, null);
        errdefer session.deinit();
        try runtime.transport_io.tlsHandshakeClient(&session, 2000);
        try std.testing.expectEqualStrings(alpn, session.getSelectedAlpn());
        return .{ .context = context, .session = session };
    }

    pub fn deinit(self: *Connection) void {
        const fd = self.session.socket_fd;
        self.session.deinit();
        runtime.socket.close(fd);
        self.context.deinit();
    }

    pub fn send(self: *Connection, bytes: []const u8) !void {
        try runtime.transport_io.tlsWriteAll(&self.session, bytes, 2000);
    }
};
