// Checks bound listener endpoint discovery without accepting message-body lookalikes.
const std = @import("std");
const tmpdir = @import("../../support/core/tmpdir.zig");
const process = @import("../../support/core/process_runner.zig");

test "process fixture: listener endpoints require exact startup records and names" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    try tmpdir.writeFile(tmp.dir(), "dns.log", "[time] [app] [INFO ] user text [listener] [INFO ] 监听器已启动: protocol=UDP addr=127.0.0.1:1111 name=one\n" ++
        "[time] [listener] [INFO ] 监听器已启动: protocol=UDP addr=127.0.0.1:2345 name=one\r\n" ++
        "[time] [listener] [INFO ] 监听器已启动: protocol=TCP addr=[::1]:3456 name=two\n");
    try std.testing.expectEqual(@as(u16, 2345), try process.listenerPort(&tmp, "dns.log", "one"));
    try std.testing.expectEqual(@as(u16, 3456), try process.listenerPort(&tmp, "dns.log", "two"));
    try std.testing.expectError(error.ListenerEndpointNotFound, process.listenerPort(&tmp, "dns.log", "on"));
    for ([_][]const u8{ "0", "65536", "bad" }) |port| {
        const line = try std.testing.allocator.print("[time] [listener] [INFO ] 监听器已启动: protocol=UDP addr=127.0.0.1:{s} name=one\n", .{port});
        defer std.testing.allocator.free(line);
        try tmpdir.writeFile(tmp.dir(), "dns.log", line);
        try std.testing.expectError(error.InvalidListenerEndpoint, process.listenerPort(&tmp, "dns.log", "one"));
    }
    try tmpdir.writeFile(tmp.dir(), "dns.log", "[time] [listener] [INFO ] 监听器已启动: protocol=TCP addr=127.0.0.1:2345 name=one\n" ++
        "[time] [listener] [INFO ] 监听器已启动: protocol=DoH3 addr=127.0.0.1:3456 name=one\n");
    try std.testing.expectError(error.AmbiguousListenerEndpoint, process.listenerPort(&tmp, "dns.log", "one"));
}

test "process fixture: fatal startup records cannot be superseded by readiness" {
    var tmp = tmpdir.Tmp.init();
    defer tmp.deinit();
    for ([_][]const u8{
        "[listener.metrics_http] [ERROR] Metrics HTTP 管理端口启动失败: error=AddressInUse",
        "[listener.metrics_http] [ERROR] Metrics HTTP 管理端口运行失败: error=AcceptFailed",
        "[app.server] [ERROR] Metrics HTTP 管理端口启动失败: ready=0/1 failed=1 error=ListenerStartupFailed",
        "[listener.manager] [ERROR] 监听器运行失败: protocol=UDP name=local error=AddressInUse",
        "[listener.manager] [ERROR] 监听器启动超时: ready=0/1 timeout_ms=15000",
    }) |failure| {
        const text = try std.testing.allocator.print("[time] {s}\n[time] [app.server] [INFO ] 服务已启动\n", .{failure});
        defer std.testing.allocator.free(text);
        try tmpdir.writeFile(tmp.dir(), "dns.log", text);
        try std.testing.expectError(error.ListenerStartupFailed, process.waitForStartup(&tmp, "dns.log"));
    }
    try tmpdir.writeFile(tmp.dir(), "dns.log", "[time] [listener.udp] [INFO ] name=[listener.metrics_http] [ERROR] Metrics HTTP 管理端口启动失败: injected text\n" ++
        "[time] [app.server] [INFO ] 服务已启动\n");
    try process.waitForStartup(&tmp, "dns.log");
}
