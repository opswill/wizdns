// Production H3 headers distinguish static request/success paths from retained error-status references.
const std = @import("std");
const wizdns = @import("wizdns");
const h3 = wizdns.platform.bindings.http3;
const outbound = wizdns.internals.outbound.dns_client;
const response = wizdns.internals.ingress.doh.h3_response;
const Memory = @import("../../../support/transport/http3_memory.zig").Memory;

test "native QPACK production headers keep request and success paths allocation-free after warmup" {
    var request = try outbound.doh3_stream.StreamContext.init(std.testing.allocator, "dns.example:443", "/dns-query");
    defer request.deinit();
    try request.request_ctx.setContentLength(32);
    var request_headers: [7]h3.Nv = undefined;
    outbound.doh3_request.makeRequestHeaders(&request, &request_headers);
    const dns = response.makeDnsHeaders("32");
    const bad_request = response.makeTextHeaders(400, "32");
    const not_found = response.makeTextHeaders(404, "32");
    const not_allowed = response.makeTextHeaders(405, "32");
    const too_large = response.makeTextHeaders(413, "32");
    const bad_gateway = response.makeTextHeaders(502, "32");
    const unavailable = response.makeTextHeaders(503, "32");
    const Case = struct { headers: []const h3.Nv, references: bool };
    for ([_]Case{
        .{ .headers = &request_headers, .references = false },
        .{ .headers = &dns, .references = false },
        .{ .headers = &bad_request, .references = false },
        .{ .headers = &not_found, .references = false },
        .{ .headers = &not_allowed, .references = true },
        .{ .headers = &too_large, .references = true },
        .{ .headers = &bad_gateway, .references = true },
        .{ .headers = &unavailable, .references = false },
    }) |case| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        var memory: Memory = .{ .allocator = arena.allocator() };
        const api = memory.api();
        {
            var encoder: ?*h3.c.nghttp3_qpack_encoder = null;
            try std.testing.expectEqual(0, h3.c.nghttp3_qpack_encoder_new2(&encoder, 4096, 1, &api));
            defer h3.c.nghttp3_qpack_encoder_del(encoder);
            h3.c.nghttp3_qpack_encoder_set_max_dtable_capacity(encoder, 4096);
            h3.c.nghttp3_qpack_encoder_set_max_blocked_streams(encoder, 100);
            var prefix = std.mem.zeroes(h3.c.nghttp3_buf);
            defer h3.c.nghttp3_buf_free(&prefix, &api);
            var fields = std.mem.zeroes(h3.c.nghttp3_buf);
            defer h3.c.nghttp3_buf_free(&fields, &api);
            var instructions = std.mem.zeroes(h3.c.nghttp3_buf);
            defer h3.c.nghttp3_buf_free(&instructions, &api);
            var warm_bytes: usize = 0;
            for (0..32) |i| {
                h3.c.nghttp3_buf_reset(&prefix);
                h3.c.nghttp3_buf_reset(&fields);
                h3.c.nghttp3_buf_reset(&instructions);
                try std.testing.expectEqual(0, h3.c.nghttp3_qpack_encoder_encode(encoder, &prefix, &fields, &instructions, @intCast(4 * i), case.headers.ptr, case.headers.len));
                try std.testing.expect(h3.c.nghttp3_buf_len(&prefix) >= 2);
                try std.testing.expectEqual(case.references, prefix.begin[0] != 0);
                if (i == 0) {
                    warm_bytes = memory.live_bytes;
                    if (!case.references) memory.fail_after = memory.calls;
                }
            }
            if (case.references) try std.testing.expect(memory.live_bytes > warm_bytes) else try std.testing.expectEqual(warm_bytes, memory.live_bytes);
        }
        try std.testing.expectEqual(0, memory.live_bytes);
    }
}
