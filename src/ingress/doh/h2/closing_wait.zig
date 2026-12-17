// HTTP/2 closing connections retain their own queue node until pending work drains.
pub fn Handler(comptime Ctx: type) type {
    return struct {
        pub fn schedule(loop: *Ctx.Poller, conn: *Ctx.Conn) void {
            if (conn.closing_listed) return;
            loop.closing_wait.push(conn);
            conn.closing_listed = true;
        }

        pub fn processConn(loop: *Ctx.Poller, conn: *Ctx.Conn) void {
            if (conn.reaped.load(.acquire)) return;
            if (conn.hasPendingWork()) {
                schedule(loop, conn);
            } else {
                if (conn.closing_listed) {
                    loop.closing_wait.remove(conn);
                    conn.closing_listed = false;
                }
                Ctx.finalizeConnection(loop, conn);
            }
        }

        pub fn processPoller(loop: *Ctx.Poller) void {
            var next = loop.closing_wait.head;
            while (next) |conn| {
                next = conn.closing_link.next;
                processConn(loop, conn);
            }
        }
    };
}
