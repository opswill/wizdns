// Preserve allocator failure identity across native protocol error codes.
const http2 = @import("nghttp2.zig");
const quic = @import("ngtcp2.zig");
const http3 = @import("nghttp3.zig");

pub const Library = enum { http2, quic, http3 };

pub fn fromCode(library: Library, code: isize, failure: anyerror) anyerror {
    const out_of_memory: isize = switch (library) {
        .http2 => http2.NGHTTP2_ERR_NOMEM,
        .quic => quic.c.NGTCP2_ERR_NOMEM,
        .http3 => http3.c.NGHTTP3_ERR_NOMEM,
    };
    return if (code == out_of_memory) error.OutOfMemory else failure;
}
