// HTTP/1 close reasons and poller counters.

pub const CloseReason = enum {
    completed,
    peer_eof,
    peer_hup,
    poll_error,
    idle_timeout,
    request_timeout,
    queue_full,
    bad_request,
    read_error,
    write_error,
    drop,
    internal_error,
    stopping,
};

pub const ConnCloseDetail = struct {
    requests_started: usize,
    keep_alive: bool,
    reading: bool,
    buffered_len: usize,
};

pub const PollerStats = struct {
    accepted: usize = 0,
    live_peak: usize = 0,
    closed: usize = 0,
    requests_total: usize = 0,
    requests_keep_alive: usize = 0,
    requests_no_keep_alive: usize = 0,
    completed: usize = 0,
    peer_eof: usize = 0,
    peer_hup: usize = 0,
    poll_error: usize = 0,
    idle_timeout: usize = 0,
    request_timeout: usize = 0,
    queue_full: usize = 0,
    bad_request: usize = 0,
    read_error: usize = 0,
    write_error: usize = 0,
    dropped: usize = 0,
    internal_error: usize = 0,
    close_zero_requests: usize = 0,
    close_one_request: usize = 0,
    close_multi_requests: usize = 0,
    close_requests_total: usize = 0,
    completed_non_keepalive: usize = 0,
    peer_eof_idle: usize = 0,
    peer_eof_busy: usize = 0,

    pub fn noteClose(self: *PollerStats, reason: CloseReason) void {
        self.closed += 1;
        switch (reason) {
            .completed => self.completed += 1,
            .peer_eof => self.peer_eof += 1,
            .peer_hup => self.peer_hup += 1,
            .poll_error => self.poll_error += 1,
            .idle_timeout => self.idle_timeout += 1,
            .request_timeout => self.request_timeout += 1,
            .queue_full => self.queue_full += 1,
            .bad_request => self.bad_request += 1,
            .read_error => self.read_error += 1,
            .write_error => self.write_error += 1,
            .drop => self.dropped += 1,
            .internal_error => self.internal_error += 1,
            .stopping => {},
        }
    }

    pub fn noteRequest(self: *PollerStats, keep_alive: bool) void {
        self.requests_total += 1;
        if (keep_alive) {
            self.requests_keep_alive += 1;
        } else {
            self.requests_no_keep_alive += 1;
        }
    }

    pub fn noteConnCloseDetail(self: *PollerStats, detail: ConnCloseDetail, reason: CloseReason) void {
        self.close_requests_total += detail.requests_started;
        switch (detail.requests_started) {
            0 => self.close_zero_requests += 1,
            1 => self.close_one_request += 1,
            else => self.close_multi_requests += 1,
        }

        if (reason == .completed and !detail.keep_alive) {
            self.completed_non_keepalive += 1;
        }
        if (reason == .peer_eof) {
            if (detail.reading and detail.buffered_len == 0) {
                self.peer_eof_idle += 1;
            } else {
                self.peer_eof_busy += 1;
            }
        }
    }
};
