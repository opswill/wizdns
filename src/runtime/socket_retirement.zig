// Owner-controlled retirement of adopted sockets; unregistered sockets close locally.
const socket = @import("../platform/mod.zig").compat.socket;

/// Owner-thread-only callback. True transfers the close to the registration owner;
/// false means the fd was never adopted and the caller must close it locally.
/// An owner retirement failure must not return false and permit an unsafe close.
/// The context must outlive every bound transport, including its final deinit.
pub const Sink = struct {
    context: *anyopaque,
    retire_fn: *const fn (*anyopaque, socket.socket_t) bool,
};

pub fn close(sink: ?Sink, fd: socket.socket_t) void {
    if (sink) |owner| if (owner.retire_fn(owner.context, fd)) return;
    socket.close(fd);
}
