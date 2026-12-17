// ingress/doh/request/decode.zig - Extract DNS messages from validated DoH requests.

const std = @import("std");
const doh = @import("../../../wire/doh.zig");
const types = @import("types.zig");

pub const DecodeError = error{
    InvalidDoHRequest,
    OutOfMemory,
};

pub fn prepareDnsQueryWithGetScratch(
    allocator: std.mem.Allocator,
    request: types.DoHRequestView,
    post_ownership: types.QueryOwnership,
    get_scratch: ?[]u8,
) DecodeError!types.PreparedQuery {
    const validated_path = request.path orelse return error.InvalidDoHRequest;
    const post_mode: doh.PostBodyMode = switch (post_ownership) {
        .borrowed => .borrow,
        .allocator_owned => .copy,
        .transferred => unreachable,
    };

    const method = request.method orelse return error.InvalidDoHRequest;
    const parsed = doh.parseDnsQueryFromPartsWithScratch(
        allocator,
        method.asSlice(),
        validated_path,
        request.body,
        post_mode,
        get_scratch,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidDoHRequest,
    };

    return .{
        .bytes = parsed.bytes,
        .ownership = if (method == .get and !parsed.used_scratch) .allocator_owned else if (method == .get) .borrowed else post_ownership,
    };
}
