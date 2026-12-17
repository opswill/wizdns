// tests/internals/root.zig - centralized test-only imports for internal source entry points.

pub const outbound = struct {
    pub const dns_client = struct {
        pub const protocol = @import("src/outbound/dns_client/protocol.zig");
        pub const client = @import("src/outbound/dns_client/client.zig");
        pub const async_driver = @import("src/outbound/dns_client/async_driver.zig");
        pub const stream_schedule = @import("src/outbound/dns_client/stream_schedule.zig");
        pub const ready_queue = @import("src/outbound/dns_client/ready_queue.zig");
        pub const request_objects = @import("src/outbound/dns_client/request_objects.zig");
        pub const async_request_tracker = @import("src/outbound/dns_client/async_request_tracker.zig");
        pub const reuse_limits = @import("src/outbound/dns_client/reuse_limits.zig");
        pub const tls_resumption = @import("src/outbound/dns_client/tls_resumption.zig");
        pub const udp = @import("src/outbound/dns_client/udp/client.zig");
        pub const udp_state = @import("src/outbound/dns_client/udp/state.zig");
        pub const udp_request_store = @import("src/outbound/dns_client/udp/request_store.zig");
        pub const tcp = @import("src/outbound/dns_client/tcp/client.zig");
        pub const dot = @import("src/outbound/dns_client/dot/client.zig");
        pub const dns_stream_queues = @import("src/outbound/dns_client/dns_stream/queues.zig");
        pub const framed_dns = @import("src/outbound/dns_client/dns_stream/framed_dns.zig");
        pub const quic_async_driver_core = @import("src/outbound/dns_client/quic/async_driver_core.zig");
        pub const doh2_io = @import("src/outbound/dns_client/doh/h2/io.zig");
        pub const doh3_io = @import("src/outbound/dns_client/doh/h3/io.zig");
        pub const doq_io = @import("src/outbound/dns_client/doq/io.zig");
        pub const quic_tls = @import("src/outbound/dns_client/quic/tls.zig");
        pub const quic_udp_channel = @import("src/outbound/dns_client/quic/udp_channel.zig");
        pub const doh_auto_requests = @import("src/outbound/dns_client/doh/auto/requests.zig");
        pub const doh_auto_driver = @import("src/outbound/dns_client/doh/auto/driver.zig");
        pub const doh1_driver = @import("src/outbound/dns_client/doh/h1/driver.zig");
        pub const doh1_http = @import("src/outbound/dns_client/doh/h1/http.zig");
        pub const doh1_request_context = @import("src/outbound/dns_client/doh/h1/request_context.zig");
        pub const doh1_request_pool = @import("src/outbound/dns_client/doh/h1/request_pool.zig");
        pub const doh2_callbacks = @import("src/outbound/dns_client/doh/h2/callbacks.zig");
        pub const doh2_driver = @import("src/outbound/dns_client/doh/h2/driver.zig");
        pub const doh2_client = @import("src/outbound/dns_client/doh/h2/client.zig");
        pub const doh2_stream = @import("src/outbound/dns_client/doh/h2/stream.zig");
        pub const doh2_stream_flow = @import("src/outbound/dns_client/doh/h2/stream_flow.zig");
        pub const doh2_stream_state = @import("src/outbound/dns_client/doh/h2/stream_state.zig");
        pub const doh3_driver = @import("src/outbound/dns_client/doh/h3/async_driver.zig");
        pub const doh3_client = @import("src/outbound/dns_client/doh/h3/client.zig");
        pub const doh3_request = @import("src/outbound/dns_client/doh/h3/request.zig");
        pub const doh3_response = @import("src/outbound/dns_client/doh/h3/response.zig");
        pub const doh3_stream = @import("src/outbound/dns_client/doh/h3/stream.zig");
        pub const doh3_stream_flow = @import("src/outbound/dns_client/doh/h3/stream_flow.zig");
        pub const doh3_stream_state = @import("src/outbound/dns_client/doh/h3/stream_state.zig");
        pub const doq_driver = @import("src/outbound/dns_client/doq/async_driver.zig");
        pub const doq_client = @import("src/outbound/dns_client/doq/client.zig");
        pub const doq_write_queue = @import("src/outbound/dns_client/doq/write_queue.zig");
        pub const doq_stream = @import("src/outbound/dns_client/doq/stream.zig");
        pub const doq_stream_flow = @import("src/outbound/dns_client/doq/stream_flow.zig");
        pub const doq_stream_state = @import("src/outbound/dns_client/doq/stream_state.zig");
    };
};

pub const ingress = struct {
    pub const udp_query_owner = @import("src/ingress/udp/query_owner.zig");
    pub const udp_response_queue = @import("src/ingress/udp/response_queue.zig");
    pub const dot_connection_resources = @import("src/ingress/dot/connection_resources.zig");
    pub const dot_handshake = @import("src/ingress/dot/handshake.zig");
    pub const dns_stream = struct {
        pub const query_flow = @import("src/ingress/dns_stream/query_flow.zig");
        pub const length_prefixed = @import("src/ingress/dns_stream/length_prefixed.zig");
        pub const poller_state = @import("src/ingress/dns_stream/poller_state.zig");
    };

    pub const doh = struct {
        pub const listener = @import("src/ingress/doh/listener.zig");
        pub const request_limits = @import("src/ingress/doh/request_limits.zig");
        pub const request_types = @import("src/ingress/doh/request/types.zig");
        pub const request_validate = @import("src/ingress/doh/request/validate.zig");
        pub const request_decode = @import("src/ingress/doh/request/decode.zig");
        pub const request_execute = @import("src/ingress/doh/request/execute.zig");
        pub const response_types = @import("src/ingress/doh/response/types.zig");
        pub const stream_handoff = @import("src/ingress/doh/stream/handoff.zig");
        pub const stream_router = @import("src/ingress/doh/stream/router.zig");
        pub const stream_runtime = @import("src/ingress/doh/stream/runtime.zig");
        pub const h1_connection_resources = @import("src/ingress/doh/h1/connection_resources.zig");
        pub const h1_adapter = @import("src/ingress/doh/h1/adapter.zig");
        pub const h1_reader = @import("src/ingress/doh/h1/reader.zig");
        pub const h1_queue_cleanup = @import("src/ingress/doh/h1/queue_cleanup.zig");
        pub const h1_poller_work = @import("src/ingress/doh/h1/poller_work.zig");
        pub const h1_connection_flow = @import("src/ingress/doh/h1/connection_flow.zig");
        pub const h1_response_writer = @import("src/ingress/doh/h1/response_writer.zig");
        pub const h1_response_flow = @import("src/ingress/doh/h1/response_flow.zig");
        pub const h1_response = @import("src/ingress/doh/h1/response.zig");
        pub const h1_pending_request = @import("src/ingress/doh/h1/pending_request.zig");
        pub const h1_pending_queue = @import("src/ingress/doh/h1/pending_queue.zig");
        pub const h1_state = @import("src/ingress/doh/h1/state.zig");
        pub const h2_closing_wait = @import("src/ingress/doh/h2/closing_wait.zig");
        pub const h2_connection_io = @import("src/ingress/doh/h2/connection_io.zig");
        pub const h2_result_processor = @import("src/ingress/doh/h2/result_processor.zig");
        pub const h2_send = @import("src/ingress/doh/h2/send.zig");
        pub const h2_nghttp = @import("src/ingress/doh/h2/nghttp.zig");
        pub const h2_response_state = @import("src/ingress/doh/h2/response_state.zig");
        pub const h2_policy = @import("src/ingress/doh/h2/policy.zig");
        pub const h2_context = @import("src/ingress/doh/h2/context.zig");
        pub const h2_adapter = @import("src/ingress/doh/h2/adapter.zig");
        pub const h2_stream_storage = @import("src/ingress/doh/h2/stream_storage.zig");
        pub const h2_response_submit = @import("src/ingress/doh/h2/response_submit.zig");
        pub const h2_stream_state = @import("src/ingress/doh/h2/stream_state.zig");
        pub const h3_callbacks = @import("src/ingress/doh/h3/callbacks.zig");
        pub const h3_connection = @import("src/ingress/doh/h3/connection.zig");
        pub const h3_response = @import("src/ingress/doh/h3/response_submit.zig");
        pub const h3_stream_state = @import("src/ingress/doh/h3/stream_state.zig");
    };

    pub const doq = struct {
        pub const callback_handlers = @import("src/ingress/doq/callback_handlers.zig");
        pub const connection_output = @import("src/ingress/doq/connection_output.zig");
        pub const stream = @import("src/ingress/doq/stream.zig");
        pub const request_flow = @import("src/ingress/doq/request_flow.zig");
        pub const result_processor = @import("src/ingress/doq/result_processor.zig");
    };

    pub const quic = struct {
        pub const result_mailbox = @import("src/ingress/quic/result_mailbox.zig");
        pub const callback_guards = @import("src/ingress/quic/callback_guards.zig");
        pub const connection_loop = @import("src/ingress/quic/connection_loop.zig");
        pub const connection_owner = @import("src/ingress/quic/connection_owner.zig");
        pub const send_queue = @import("src/ingress/quic/send_queue.zig");
        pub const packet_router = @import("src/ingress/quic/packet_router.zig");
        pub const connection_routes = @import("src/ingress/quic/connection_routes.zig");
        pub const metrics_runtime = @import("src/ingress/quic/metrics_runtime.zig");
    };

    pub const metrics_http = struct {
        pub const response = @import("src/ingress/metrics_http/response.zig");
    };
};

pub const query_cache_key = @import("src/query/cache_key.zig");

pub const upstream = struct {
    pub const strategy = @import("src/upstream/strategy.zig");
    pub const resolver = struct {
        pub const circuit = @import("src/upstream/resolver/circuit.zig");
        pub const driver_pool = @import("src/upstream/resolver/driver_pool.zig");
        pub const init_config = @import("src/upstream/resolver/init_config.zig");
        pub const metrics = @import("src/upstream/resolver/metrics.zig");
        pub const resolver = @import("src/upstream/resolver/resolver.zig");
        pub const protocol_config_owner = @import("src/upstream/resolver/protocol_config_owner.zig");
        pub const lanes = @import("src/upstream/resolver/lanes.zig");
        pub const runtime_lane = @import("src/upstream/resolver/runtime_lane.zig");
        pub const runtime_control = @import("src/upstream/resolver/runtime_control.zig");
        pub const runtime_poll = @import("src/upstream/resolver/runtime_poll.zig");
        pub const socket_owner = @import("src/upstream/resolver/socket_owner.zig");
        pub const runtime_event_loop = @import("src/upstream/resolver/runtime_event_loop.zig");
        pub const runtime_lifecycle = @import("src/upstream/resolver/runtime_lifecycle.zig");
    };
};

pub const runtime = struct {
    pub const native_memory = @import("src/runtime/native_memory.zig");
    pub const stop_source = @import("src/runtime/stop_source.zig");

    pub const listener = struct {
        pub const stream_owner = @import("src/runtime/listener/stream_owner.zig");
        pub const quic_stream_ids = @import("src/runtime/listener/quic_stream_ids.zig");
        pub const quic_streams = @import("src/runtime/listener/quic_streams.zig");
        pub const datagram_owner = @import("src/runtime/listener/datagram_owner.zig");
        pub const datagram_retirement = @import("src/runtime/listener/datagram_retirement.zig");
        pub const datagram_writes = @import("src/runtime/listener/datagram_writes.zig");
        pub const datagram_expiry = @import("src/runtime/listener/datagram_expiry.zig");
        pub const datagram_loop = @import("src/runtime/listener/datagram_loop.zig");
        pub const datagram_pool = @import("src/runtime/listener/datagram_pool.zig");
        pub const datagram_runtime = @import("src/runtime/listener/datagram_runtime.zig");
        pub const datagram_socket = @import("src/runtime/listener/datagram_socket.zig");
    };
};

pub const wire = struct {
    pub const dns_response_records = @import("src/wire/dns/response_records.zig");
};

pub const transport = struct {
    pub const io = struct {
        pub const stream = @import("src/transport/io/stream.zig");
    };

    pub const tls = struct {
        pub const context = @import("src/transport/tls/context.zig");
    };

    pub const quic = struct {
        pub const runtime = @import("src/transport/quic/runtime.zig");
    };

    pub const socks5 = @import("src/transport/socks5/mod.zig");
    pub const socks5_address = @import("src/transport/socks5/address.zig");
};

pub const platform = struct {
    pub const events_poll = @import("src/platform/compat/events_poll.zig");
    pub const events_select = @import("src/platform/compat/events_select.zig");

    pub const compat = struct {
        pub const timekit_tzlib = @import("src/platform/compat/timekit_tzlib.zig");
    };
};

pub const app = struct {
    pub const upstream_plan = @import("src/app/upstream_plan.zig");
    pub const listener_plan = @import("src/app/listener_plan.zig");
    pub const server = @import("src/app/server.zig");
    pub const cache_runtime = @import("src/app/cache_runtime.zig");
    pub const log_settings = @import("src/app/log_settings.zig");
    pub const upstream_factory = @import("src/app/upstream_factory.zig");
};

pub const config_match_primitives = @import("src/config/match_primitives.zig");

pub const resources = struct {
    pub const auto_update = @import("src/resources/auto_update.zig");
    pub const content_loader = @import("src/resources/content_loader.zig");

    pub const source = struct {
        pub const limits = @import("src/resources/source/limits.zig");
        pub const remote = @import("src/resources/source/remote.zig");
        pub const remote_cache = @import("src/resources/source/remote_cache.zig");
        pub const remote_http_response = @import("src/resources/source/remote_http_response.zig");
        pub const remote_http_request = @import("src/resources/source/remote_http_request.zig");
    };

    pub const index = struct {
        pub const domain_builder = @import("src/resources/index/domain_builder.zig");
        pub const adguard_builder = @import("src/resources/index/adguard_builder.zig");
    };

    pub const format = struct {
        pub const adguard = @import("src/resources/format/adguard.zig");
        pub const build_data = @import("src/resources/format/build_data.zig");
        pub const sing_box_reader = @import("src/resources/format/sing_box_reader.zig");
        pub const domain_list = @import("src/resources/format/domain_list.zig");
        pub const hosts = @import("src/resources/format/hosts.zig");
        pub const sing_box = @import("src/resources/format/sing_box.zig");
        pub const sing_box_match = @import("src/resources/format/sing_box_match.zig");
        pub const zone_file = @import("src/resources/format/zone_file.zig");
    };

    pub const query = struct {
        pub const matcher = @import("src/resources/query/matcher.zig");
    };
};

pub const rules = struct {
    pub const action = @import("src/rules/action.zig");
    pub const request_match = @import("src/rules/request_match.zig");
    pub const response_match = @import("src/rules/response_match.zig");
};

pub const observability = struct {
    pub const logger_rotation = @import("src/observability/logger_rotation.zig");
    pub const logger_timing = @import("src/observability/logger_timing.zig");
    pub const logger_async = @import("src/observability/logger_async.zig");
    pub const metrics_runtime_snapshot = @import("src/observability/metrics_runtime_snapshot.zig");
    pub const metrics_buckets = @import("src/observability/metrics_buckets.zig");
    pub const metrics_format = @import("src/observability/metrics_format.zig");
    pub const metrics_format_json = @import("src/observability/metrics_format_json.zig");
    pub const metrics_json_writer = @import("src/observability/metrics_json_writer.zig");
};
