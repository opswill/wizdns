// Shared HTTP request limits for all DoH listener versions.

const dns_framing = @import("../../wire/dns/framing.zig");

pub const MAX_BODY_BYTES: usize = dns_framing.MAX_PAYLOAD_BYTES;
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
pub const MAX_HEADER_FIELDS: usize = 128;
pub const INLINE_BODY_BYTES: usize = 512;
pub const INLINE_GET_DECODE_BYTES: usize = 512;
pub const LOG_PATH_BYTES: usize = 120;
