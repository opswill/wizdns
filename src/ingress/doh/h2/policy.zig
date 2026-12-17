// DoH HTTP/2 listener constants and capacity policy.

pub const MAX_PENDING_SEND_BYTES: usize = 4 * 1024 * 1024;
pub const READ_BUFFER_BYTES: usize = 16 * 1024;
pub const SEND_BATCH_TARGET_BYTES: usize = 256 * 1024;
pub const PendingSendWait = enum {
    none,
    read,
    write,
};
