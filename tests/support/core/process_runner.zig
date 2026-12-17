// Test support for spawning, probing and gracefully stopping WizDNS processes.
const std = @import("std");
const wizdns = @import("wizdns");
const tmpdir = @import("tmpdir.zig");
const trace = @import("../platform/process_trace.zig");
const subprocess = @import("../platform/subprocess.zig");

const socket = wizdns.platform.compat.socket;
const dns_resolve = wizdns.platform.compat.dns_resolve;

/// Resolves the selected WizDNS binary path before a subprocess changes working directory.
pub fn resolveBinaryPath(allocator: std.mem.Allocator) ![:0]u8 {
    const configured = std.process.Environ.getAlloc(std.testing.environ, allocator, "WIZDNS_TEST_BIN") catch |err| switch (err) {
        error.EnvironmentVariableMissing => try allocator.dupe(u8, @import("test_paths").binary),
        else => return err,
    };
    defer allocator.free(configured);
    return std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, configured, allocator);
}

pub fn spawnWithConfig(tmp: *tmpdir.Tmp, cfg_name: []const u8, cfg: []const u8) !std.process.Child {
    try tmpdir.writeFile(tmp.dir(), cfg_name, cfg);
    return spawnWizdns(tmp.dir(), cfg_name);
}

/// Read one listener's bound endpoint after waitForStartup; never probe with a DNS query.
pub fn listenerPort(tmp: *tmpdir.Tmp, filename: []const u8, name: []const u8) !u16 {
    const log = try tmp.dir().readFileAlloc(std.testing.io, filename, std.testing.allocator, .limited(16 * 1024 * 1024));
    defer std.testing.allocator.free(log);
    var found: ?u16 = null;
    var lines = std.mem.splitScalar(u8, log, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (!std.mem.startsWith(u8, line, "[")) continue;
        const timestamp_end = std.mem.indexOf(u8, line, "] ") orelse continue;
        const record = line[timestamp_end + 2 ..];
        if (!std.mem.startsWith(u8, record, "[")) continue;
        const scope_end = std.mem.indexOf(u8, record, "] ") orelse continue;
        if (!std.mem.startsWith(u8, record[scope_end..], "] [INFO ] 监听器已启动: protocol=")) continue;
        const address_start = (std.mem.indexOf(u8, record, " addr=") orelse continue) + " addr=".len;
        const endpoint = record[address_start..];
        const name_start = std.mem.indexOf(u8, endpoint, " name=") orelse continue;
        if (!std.mem.eql(u8, endpoint[name_start + " name=".len ..], name)) continue;
        const address = endpoint[0..name_start];
        const colon = std.mem.lastIndexOfScalar(u8, address, ':') orelse return error.InvalidListenerEndpoint;
        const port = std.fmt.parseInt(u16, address[colon + 1 ..], 10) catch return error.InvalidListenerEndpoint;
        if (port == 0) return error.InvalidListenerEndpoint;
        _ = dns_resolve.parseIpLiteral(std.mem.trim(u8, address[0..colon], "[]"), port) catch return error.InvalidListenerEndpoint;
        if (found != null) return error.AmbiguousListenerEndpoint;
        found = port;
    }
    return found orelse error.ListenerEndpointNotFound;
}

pub fn pickEphemeralTcpPort() !u16 {
    const sockfd = try socket.socket(socket.AF.INET, socket.SOCK.STREAM, socket.IPPROTO.TCP);
    defer socket.close(sockfd);

    var bind_addr = dns_resolve.initIp4(.{ 127, 0, 0, 1 }, 0);
    try socket.bind(sockfd, bind_addr.sockaddrConst(), bind_addr.getOsSockLen());

    var got: dns_resolve.Address = .{ .storage = std.mem.zeroes(socket.sockaddr_storage), .len = @sizeOf(socket.sockaddr_storage) };
    try socket.getsockname(sockfd, got.sockaddrMut(), &got.len);
    return got.getPort();
}

fn spawnWizdnsWithCapturedStderr(cwd_dir: std.Io.Dir, cfg_name: []const u8, mode: ?trace.Mode) !std.process.Child {
    const bin_path = try resolveBinaryPath(std.testing.allocator);
    defer std.testing.allocator.free(bin_path);
    const stderr_name = try std.testing.allocator.print("wizdns-{s}.stderr.log", .{cfg_name});
    defer std.testing.allocator.free(stderr_name);
    const stderr_file = try cwd_dir.createFile(std.testing.io, stderr_name, .{});
    defer stderr_file.close(std.testing.io);
    if (mode) |selected| return trace.spawn(cwd_dir, bin_path, cfg_name, stderr_file, selected);
    return subprocess.spawn(std.testing.io, std.testing.allocator, &.{ bin_path, "-c", cfg_name }, cwd_dir, stderr_file);
}

pub fn spawnWizdns(cwd_dir: std.Io.Dir, cfg_name: []const u8) !std.process.Child {
    return spawnWizdnsWithCapturedStderr(cwd_dir, cfg_name, null);
}

fn shutdownWatchdog(id: std.process.Child.Id, expired: *std.atomic.Value(bool), timeout_ms: u32) !void {
    try std.Io.sleep(std.testing.io, .fromMilliseconds(timeout_ms), .awake);
    expired.store(true, .release);
    subprocess.forceStop(id);
}

/// Request platform-native shutdown and require an actual zero exit before the deadline.
pub fn stopGracefully(child: *std.process.Child) !void {
    try subprocess.requestStop(child.id.?);
    try std.testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try waitForExit(child, 10000));
}

/// Flush service logs before teardown, including failed tests.
pub fn cleanupChild(child: *std.process.Child) void {
    if (child.id == null) return;
    stopGracefully(child) catch |err| {
        child.kill(std.testing.io);
        std.log.err("service cleanup failed: {t}", .{err});
    };
}

pub fn waitForExit(child: *std.process.Child, timeout_ms: u32) !std.process.Child.Term {
    std.debug.assert(timeout_ms > 0);
    const id = try subprocess.retain(child.id.?);
    defer subprocess.release(id);
    const started = wizdns.platform.compat.time.monotonicNs();
    var expired: std.atomic.Value(bool) = .init(false);
    const term = blk: {
        var watchdog = try std.Io.concurrent(std.testing.io, shutdownWatchdog, .{ id, &expired, timeout_ms });
        defer _ = watchdog.cancel(std.testing.io) catch {};
        break :blk try child.wait(std.testing.io);
    };
    const elapsed = wizdns.platform.compat.time.monotonicNs() - started;
    if (expired.load(.acquire) or elapsed >= @as(u64, timeout_ms) * std.time.ns_per_ms) return error.GracefulShutdownTimeout;
    if (!std.meta.eql(term, std.process.Child.Term{ .exited = 0 })) {
        if (subprocess.exitCode(id)) |raw_code| {
            std.debug.print("child exit status: term={any} windows_exit_code=0x{x:0>8}\n", .{ term, raw_code });
        }
    }
    return term;
}

/// Test-side syscall injection exercises the production capability selector, including static binaries.
pub fn spawnWithConfigPoll(tmp: *tmpdir.Tmp, cfg_name: []const u8, cfg: []const u8) !std.process.Child {
    try tmpdir.writeFile(tmp.dir(), cfg_name, cfg);
    return spawnWizdnsWithCapturedStderr(tmp.dir(), cfg_name, .fallback);
}

/// Reject a successful protocol run that silently remained on a native backend.
pub fn expectPollBackend(tmp: *tmpdir.Tmp, filename: []const u8) !void {
    const file = try tmp.dir().openFile(std.testing.io, filename, .{});
    defer file.close(std.testing.io);
    var buffer: [65536]u8 = undefined;
    const count = try file.readPositionalAll(std.testing.io, &buffer, 0);
    try std.testing.expect(count < buffer.len);
    var lines = std.mem.splitScalar(u8, buffer[0..count], '\n');
    var found = false;
    while (lines.next()) |line| {
        if (std.mem.find(u8, line, "event backend:") == null) continue;
        found = true;
        try std.testing.expect(std.mem.find(u8, line, "kind=poll fallback=UnsupportedEventBackend migrating=false") != null);
    }
    try std.testing.expect(found);
}

/// Inject only syscall-level WouldBlock; no request retries or protocol hooks.
pub fn spawnWithConfigBlockedSend(tmp: *tmpdir.Tmp, cfg_name: []const u8, cfg: []const u8) !std.process.Child {
    try tmpdir.writeFile(tmp.dir(), cfg_name, cfg);
    return spawnWizdnsWithCapturedStderr(tmp.dir(), cfg_name, .blocked_send);
}

pub fn waitForStartup(tmp: *tmpdir.Tmp, filename: []const u8) !void {
    const time = wizdns.platform.compat.time;
    const deadline = time.monotonicNs() +
        (wizdns.runtime.startup_latch.DEFAULT_WAIT_TIMEOUT_MS + 5000) * std.time.ns_per_ms;
    var buffer: [32768]u8 = undefined;
    var offset: u64 = 0;
    var retained: usize = 0;
    var discard_line = false;
    while (time.monotonicNs() < deadline) {
        if (tmp.dir().openFile(std.testing.io, filename, .{})) |file| {
            defer file.close(std.testing.io);
            while (time.monotonicNs() < deadline) {
                const n = try file.readPositionalAll(std.testing.io, buffer[retained..], offset);
                if (n == 0) break;
                offset += n;
                const text = buffer[0 .. retained + n];
                var start: usize = 0;
                for (text, 0..) |byte, index| {
                    if (byte != '\n') continue;
                    const line = std.mem.trimEnd(u8, text[start..index], "\r");
                    if (!discard_line and std.mem.startsWith(u8, line, "[")) {
                        if (std.mem.indexOf(u8, line, "] ")) |timestamp_end| {
                            const record = line[timestamp_end + 2 ..];
                            inline for (.{
                                "[listener.manager] [ERROR] 监听器启动失败:",
                                "[listener.manager] [ERROR] 监听器启动超时:",
                                "[listener.manager] [ERROR] 监听器运行失败:",
                                "[listener.metrics_http] [ERROR] Metrics HTTP 管理端口启动失败:",
                                "[app.server] [ERROR] Metrics HTTP 管理端口启动失败:",
                            }) |failure| {
                                if (std.mem.startsWith(u8, record, failure)) return error.ListenerStartupFailed;
                            }
                            if (std.mem.eql(u8, record, "[app.server] [INFO ] 服务已启动")) return;
                        }
                    }
                    start = index + 1;
                    discard_line = false;
                }
                retained = text.len - start;
                if (retained == buffer.len) {
                    retained = 0;
                    discard_line = true;
                } else std.mem.copyForwards(u8, buffer[0..retained], text[start..]);
            }
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }
        time.sleepNs(10 * std.time.ns_per_ms);
    }
    return error.StartupTimeout;
}

/// Trace real send backpressure; only backend capability failure may be injected.
pub fn spawnWithConfigObservedSend(tmp: *tmpdir.Tmp, cfg_name: []const u8, cfg: []const u8, force_poll: bool) !std.process.Child {
    try tmpdir.writeFile(tmp.dir(), cfg_name, cfg);
    return spawnWizdnsWithCapturedStderr(tmp.dir(), cfg_name, .{ .observed_send = force_poll });
}

/// Linux-only syscall injection; faults never enter product configuration.
pub fn spawnWithConfigFault(tmp: *tmpdir.Tmp, name: []const u8, config: []const u8, fault: trace.Fault) !std.process.Child {
    try tmpdir.writeFile(tmp.dir(), name, config);
    return spawnWizdnsWithCapturedStderr(tmp.dir(), name, .{ .fault = fault });
}
