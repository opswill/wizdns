// Observes TLS transport counters so multi-record tests start after all peer writes arrive.
const std = @import("std");
const wizdns = @import("wizdns");
const compat = wizdns.platform.compat;
const ssl = wizdns.platform.bindings.ssl;
const Session = wizdns.internals.transport.tls.context.TLSSession;
const BIO = opaque {};

extern "c" fn SSL_get_rbio(session: *const ssl.SSL) ?*BIO;
extern "c" fn SSL_get_wbio(session: *const ssl.SSL) ?*BIO;
extern "c" fn BIO_number_read(bio: *const BIO) u64;
extern "c" fn BIO_number_written(bio: *const BIO) u64;

pub fn waitForPeerWrites(allocator: std.mem.Allocator, sender: *Session, receiver: *Session, timeout_ms: u64) !void {
    const written = BIO_number_written(SSL_get_wbio(sender.ssl orelse return error.MissingTlsSession) orelse return error.MissingTlsBio);
    const read = BIO_number_read(SSL_get_rbio(receiver.ssl orelse return error.MissingTlsSession) orelse return error.MissingTlsBio);
    if (read > written) return error.InvalidTlsCounters;
    const pending = std.math.cast(usize, written - read) orelse return error.TlsBufferTooLarge;
    if (pending == 0) return;
    const buffer = try allocator.alloc(u8, pending);
    defer allocator.free(buffer);
    const deadline = compat.net.makeDeadlineNs(timeout_ms);
    while (true) {
        try compat.net.waitSocketUntil(receiver.socket_fd, @intCast(compat.poll.POLL.IN), deadline);
        const count = compat.net.recv(receiver.socket_fd, buffer, compat.net.MSG.PEEK) catch |err| switch (err) {
            error.WouldBlock, error.Interrupted => continue,
            else => return err,
        };
        if (count == pending) return;
        if (count == 0) return error.ConnectionClosed;
        // Readability can precede the remaining TCP segments; observe without consuming TLS input.
        try std.Thread.yield();
    }
}
