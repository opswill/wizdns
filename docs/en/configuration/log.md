#### Logging (global.log)

`global.log` controls log output.

> Without `global.log`, runtime logging is disabled; configuration and startup failures are still reported in the terminal. When logging is configured, `level` is required.

| Field | Type | Required | Description |
|---|---|---|---|
| `level` | `string` | Yes | Log level: `debug` / `info` / `warn` / `error` (`err` is also accepted) |
| `output` | `string` | No | Output destination. Omitted or `console` writes to the terminal; other values are file paths. |
| `rotate` | `object` | No | Rotation settings, applied only to file output and ignored for console output. |


When `output` is a file path, the following `rotate` fields are available:

| Field | Type | Required | Description |
|---|---|---|---|
| `max_size` | `integer` | No | Maximum file size in MB, `> 0` |
| `daily` | `boolean` | No | Rotate daily in the local timezone |
| `max_files` | `integer` | No | Number of historical archives to retain; default `7`, must be `>= 1` |

Historical logs are compressed into gzip archives, retaining the most recent `max_files` by time.

> If `rotate` is configured, at least one trigger is required: `daily = true` or `max_size`.

---

#### Minimal configuration (console output)

```json
{
  "$schema": "./config.schema.json",
  "global": {
    "log": {
      "level": "info"
    }
  }
}
```

#### Full configuration (file output and rotation)

```json
{
  "$schema": "./config.schema.json",
  "global": {
    "log": {
      "level": "debug",
      "output": "dns.log",
      "rotate": {
        "daily": true,
        "max_size": 10,
        "max_files": 7
      }
    }
  }
}
```

#### Log levels

| Level | Output | Use case |
|---|---|---|
| `debug` | All logs, including request details and rule matching | Troubleshooting |
| `info` | Startup, configuration summary, resource updates, key upstream/listener states | **Recommended for production** |
| `warn` | Recoverable conditions such as timeouts and retries | Production |
| `error` | Serious errors such as startup or resource loading failures | Production |

Log levels act as thresholds, from most to least detailed: `debug` > `info` > `warn` > `error`.

- `debug` emits the most detailed diagnostic information.
- `info` emits `info` / `warn` / `error`.
- `warn` emits only `warn` / `error`.
- `error` emits errors only.

A `request id` correlates logs for the same DNS request across listeners, rules, caches and upstreams.

Logs with a `request id` also include elapsed time since that request first appeared, such as `+12.345 ms`, to help inspect processing time.

This measures the log tracking span. Timing restarts after more than 60 seconds of inactivity or when tracking records are removed. Use metrics for query latency statistics.

#### Notes

- Use at least `info` in production; temporarily switch to `debug` for troubleshooting.
- Ensure the process can write to the target directory for file output.
- Rotation failures emit diagnostics; failed compression leaves the uncompressed archive. Disk or permission problems may temporarily cause archive counts to exceed `max_files`.
- `.gz.tmp` files are incomplete compression output, not valid archives. Leftover temporary files can be removed after shutdown.
- If the log file cannot be reopened after rotation, output switches to the console and `wizdns_logger_sink_write_error_total` increases. Fix permissions or disk issues, then restart WizDNS to restore file output.
- File output appends to existing files by default.
- A configured `rotate` requires at least one trigger (`daily = true` or `max_size > 0`).

The default system timezone is resolved on first use (checking `TZ` with the supported timezone syntax before falling back to the OS local timezone). Restart WizDNS after changing the timezone, `TZ`, or timezone database so log timestamps and daily rotation use the new data.
