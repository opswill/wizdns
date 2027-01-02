# Logging (global.log)

`global.log` controls WizDNS runtime log verbosity, output destination (console or file), and automatic log rotation.

> Omitting `global.log` or setting it to `null` disables runtime logging (configuration and startup errors still print to the terminal). When `global.log` is configured, `level` is required.

## Complete configuration: enable debug logging and trace a query

This configuration writes `debug` logs to the console so you can trace a single DNS query end to end:

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
    "log": {
      "level": "debug"
    }
  },
  "listeners": [
    {
      "name": "local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "dns",
        "protocol": "udp",
        "address": "1.1.1.1",
        "port": 53
      }
    }
  ]
}
```

Start WizDNS and send one test query:

```sh
dig @127.0.0.1 -p 5353 example.com A
```

Locate the completion line by domain name in the console output, then follow the same `request id` across listeners, rules, cache, and upstreams.

> Debug logs may contain client IP addresses and queried domains. Redact them before sharing, and restore `level` to `info` once troubleshooting is complete.

## Fields

### `global.log`

| Field | Type | Required | Default | Description |
|---|---|---|---|---|
| `level` | `string` | Yes | — | Log level: `debug` / `info` / `warn` / `error` |
| `output` | `string` | No | `console` | Destination. Omitted, `null`, or `"console"` writes to the terminal; any other non-empty string is treated as a file path (empty strings are rejected) |
| `rotate` | `object` | No | `null` | Rotation settings; applies only to file output and is ignored for console output |

### `global.log.rotate`

Available when `output` is a file path. Historical logs are compressed into `.gz` archives by default, retaining the most recent `max_files` archives by time.

| Field | Type | Required | Default | Range & notes |
|---|---|---|---|---|
| `max_size` | `integer` | No | `null` | Maximum single file size in MB; must be `>= 1` |
| `daily` | `boolean` | No | `false` | Rotate daily in the local timezone |
| `max_files` | `integer` | No | `7` | Maximum historical compressed archives to retain; must be `>= 1` |

> When `rotate` is configured, at least one trigger is required: `daily: true` or `max_size >= 1`.

## Log levels

Log levels act as thresholds from most to least detailed: `debug` > `info` > `warn` > `error`:

| Level | Output | Use case |
|---|---|---|
| `debug` | All logs, including request details, rule matching, and trace spans | Troubleshooting |
| `info` | Startup info, config summary, resource updates, key listener/upstream states (includes `warn` / `error`) | **Recommended for production** |
| `warn` | Recoverable issues such as timeouts and retries (includes `error`) | Production |
| `error` | Serious failures such as startup or resource loading errors | Production |

## Common configurations

The examples below listen on localhost `127.0.0.1:5353`:

### Production default: console `info` logging

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
    "log": {
      "level": "info"
    }
  },
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "dns",
        "protocol": "udp",
        "address": "1.1.1.1",
        "port": 53
      }
    }
  ]
}
```

### File output with automatic rotation

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "global": {
    "log": {
      "level": "info",
      "output": "dns.log",
      "rotate": {
        "daily": true,
        "max_size": 10,
        "max_files": 7
      }
    }
  },
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "dns",
        "protocol": "udp",
        "address": "1.1.1.1",
        "port": 53
      }
    }
  ]
}
```

## Details and internals

- **Request correlation and elapsed time**: Logs carrying a `request id` correlate events for the same DNS query across listeners, rules, cache, and upstreams, and automatically include elapsed time since the request first appeared (for example, `+12.345 ms`). This elapsed time tracks only the log correlation span and resets after more than 60 seconds of inactivity or once tracking records are evicted; use [metrics](/en/configuration/metrics.md) for query latency statistics.
- **Permissions and append mode**: File output appends to existing files by default. Ensure the process has write permission to the target directory.
- **Rotation and fallback**: Rotation failures emit diagnostics; failed compression preserves the uncompressed archive; disk or permission issues may temporarily leave more than `max_files` archives. If the active log file cannot be reopened after rotation, output falls back to the console and `wizdns_logger_sink_write_error_total` increments; fix the environment and restart WizDNS to restore file output.
- **Temporary files**: `.gz.tmp` files are incomplete compression outputs, not valid archives, and can be removed after shutdown.
- **Timezone resolution**: The default system timezone is resolved on first use (checking `TZ` with supported timezone syntax before falling back to the OS local timezone). Restart WizDNS after changing the system timezone, `TZ`, or timezone database so log timestamps and daily rotation pick up the update.

## Related documentation

- [Global settings (global)](/en/configuration/global.md)
- [Caching (global.cache)](/en/configuration/cache.md)
- [Monitoring (global.metrics)](/en/configuration/metrics.md)
