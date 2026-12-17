// ingress/quic/callback_guards.zig - QUIC C callback pointer guards
const logger = @import("../../observability/logger.zig");

pub fn connectionFromUserData(
    scope: []const u8,
    protocol_label: []const u8,
    comptime Connection: type,
    user_data: ?*anyopaque,
    callback_name: []const u8,
) ?*Connection {
    const ptr = user_data orelse {
        logger.warn(scope, "回调缺少连接 user_data: protocol={s} callback={s}", .{ protocol_label, callback_name });
        return null;
    };
    return @ptrCast(@alignCast(ptr));
}

pub fn payloadSlice(
    scope: []const u8,
    protocol_label: []const u8,
    data: [*c]const u8,
    datalen: usize,
    callback_name: []const u8,
    stream_id: i64,
) ?[]const u8 {
    if (datalen == 0) return &[_]u8{};

    const ptr = data orelse {
        logger.warn(scope, "回调缺少 payload 指针: protocol={s} callback={s} stream_id={d} len={d}", .{ protocol_label, callback_name, stream_id, datalen });
        return null;
    };
    return ptr[0..datalen];
}

pub fn payloadPtr(
    scope: []const u8,
    protocol_label: []const u8,
    data: [*c]const u8,
    datalen: usize,
    callback_name: []const u8,
    stream_id: i64,
) ?[*]const u8 {
    const payload = payloadSlice(scope, protocol_label, data, datalen, callback_name, stream_id) orelse return null;
    return if (payload.len == 0) (&[_]u8{})[0..].ptr else payload.ptr;
}
