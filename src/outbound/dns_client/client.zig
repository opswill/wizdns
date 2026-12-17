// outbound/dns_client/client.zig - 出站 DNS client factory

const std = @import("std");
const protocol = @import("protocol.zig");

const driver = @import("async_driver.zig");
const udp = @import("udp/client.zig");
const tcp = @import("tcp/client.zig");
const dot = @import("dot/client.zig");
const doh_auto = @import("doh/auto/driver.zig");
const doh1 = @import("doh/h1/driver.zig");
const doh2 = @import("doh/h2/driver.zig");
const doh3_async = @import("doh/h3/async_driver.zig");
const doq_async = @import("doq/async_driver.zig");

pub fn createAsyncDriver(
    io: std.Io,
    allocator: std.mem.Allocator,
    config: protocol.ProtocolConfig,
) !driver.AsyncDriver {
    // 低层统一入口也执行协议约束校验，避免内部调用绕过配置校验后在握手阶段触发更晚的错误。
    try config.validate();

    return switch (config.protocol) {
        .udp => {
            const d = try udp.UdpAsyncDriver.init(allocator, config);
            return d.asDriver();
        },
        .tcp => {
            const d = try tcp.TcpAsyncDriver.init(allocator, config);
            return d.asDriver();
        },
        .dot => {
            const d = try dot.DotAsyncDriver.init(allocator, config);
            return d.asDriver();
        },
        .doh => {
            if (protocol.fixedDohConfig(config)) |fixed_config| return createAsyncDriver(io, allocator, fixed_config);
            const d = try doh_auto.DohAutoAsyncDriver.init(io, allocator, config);
            return d.asDriver();
        },
        .doh1 => {
            const d = try doh1.Doh1AsyncDriver.init(io, allocator, config);
            return d.asDriver();
        },
        .doh2 => {
            const d = try doh2.DohAsyncDriver.init(io, allocator, config);
            return d.asDriver();
        },
        .doh3 => {
            const d = try doh3_async.Doh3AsyncDriver.init(io, allocator, config);
            return d.asDriver();
        },
        .doq => {
            const d = try doq_async.DoqAsyncDriver.init(io, allocator, config);
            return d.asDriver();
        },
    };
}
