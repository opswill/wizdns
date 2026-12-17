// DoT handshake registration failure must stop the caller before connection reuse.
const std = @import("std");
const wizdns = @import("wizdns");
const TestConn = struct {
    tls_session: struct {
        pub fn accept(_: *@This()) !void {}
    } = .{},
    peer_addr: wizdns.platform.compat.dns_resolve.Address = wizdns.platform.compat.dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 853),
    handshake_done: bool = false,
    phase: enum { handshaking, reading_len } = .handshaking,
    deadline_ns: ?u64 = null,
    pub fn setReadInterest(_: *@This()) void {}
    pub fn setWriteInterest(_: *@This()) void {}
};
const TestPoller = struct { closed: bool = false };
const Handshake = wizdns.internals.ingress.dot_handshake.Handler(struct {
    pub const scope = "test.dot";
    pub const Poller = TestPoller;
    pub const Conn = TestConn;
    pub const Address = wizdns.platform.compat.dns_resolve;
    pub fn updatePollRegistration(_: *TestPoller, _: *TestConn) !void {
        return error.RegistrationFailed;
    }
    pub fn closeConnection(poller: *TestPoller, _: *TestConn, _: anytype, _: []const u8) void {
        poller.closed = true;
    }
});
test "DoT handshake does not report success after registration closes connection" {
    var conn: TestConn = .{};
    var poller: TestPoller = .{};
    try std.testing.expectError(error.HandshakeFailed, Handshake.driveHandshake(&poller, &conn, false));
    try std.testing.expect(poller.closed);
}
