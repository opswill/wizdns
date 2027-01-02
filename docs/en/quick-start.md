# Quick Start

This guide starts a local-only UDP DNS proxy on `127.0.0.1:5353`, requiring no elevated privileges to run or verify.

## 1. Download and extract

Download the archive matching your OS and CPU architecture from [GitHub Releases](https://github.com/opswill/wizdns/releases). For Linux x86_64 (static musl build):

```sh
curl -fLO https://github.com/opswill/wizdns/releases/latest/download/wizdns-linux-x86_64-musl.tar.gz
tar -xzf wizdns-linux-x86_64-musl.tar.gz
cd linux-x86_64-musl
```

See [Installation](/en/install.md) for all platform package names. Each archive extracts into a platform directory; the Windows binary is named `wizdns.exe`.

## 2. Save the configuration

Below is a **complete minimal configuration**. Save it as `config.json` in the extracted directory (replacing the bundled default file). Replace `1.1.1.1:53` with any DNS server reachable from your network if needed.

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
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

> `"$schema"` is only for editor completion and validation; WizDNS ignores it at runtime. Inside a cloned repository, you can point it to `"./config.schema.json"`.

## 3. Start WizDNS

**Linux / macOS / FreeBSD:**

```sh
./wizdns -c config.json
```

**Windows PowerShell:**

```powershell
.\wizdns.exe -c .\config.json
```

Keep this terminal running and press `Ctrl+C` to stop. If startup fails, check the terminal output for configuration, listener, or upstream errors.

### CLI options

| Flag | Description |
| --- | --- |
| `-c, --config <path>` | Path to the configuration file (default: `config.json` in the current directory) |
| `-h, --help` | Print help and exit |
| `--version` | Print WizDNS version and the Zig version used to build it |

## 4. Verify a query

Run either command in a second terminal (targets the local proxy directly without changing system DNS):

**dig (Linux / macOS / FreeBSD):**

```sh
dig @127.0.0.1 -p 5353 example.com A
```

**nslookup (Windows PowerShell):**

```powershell
nslookup -type=A -port=5353 example.com 127.0.0.1
```

- `dig`: Confirm `SERVER` is `127.0.0.1#5353`, status is `NOERROR`, and `ANSWER SECTION` contains an A record.
- `nslookup`: Confirm an IPv4 address is returned under the queried name.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Address already in use | Port `5353` may be used by mDNS. Change both the listener and test command to `1053`, keeping upstream port `53`. |
| Process runs silently | Runtime logging is off in the minimal config. Add `"global": {"log": {"level": "debug"}}` at the top level and restart to trace queries. |
| Timeout or `SERVFAIL` | Run `dig @1.1.1.1 example.com A` on the same host. If direct reachability also fails, switch to a reachable upstream DNS. |
| Test works but apps bypass WizDNS | This example only tests local UDP `5353`. System resolvers typically use port `53`; see [Installation](/en/install.md) to configure and verify UDP and TCP before switching. |

## Next steps

- **Serve your LAN**: See [Listeners](/en/configuration/listeners.md). When binding beyond localhost, also configure firewall or `source_addr` access-control rules.
- **Encrypted upstreams and failover**: See [Upstreams](/en/configuration/upstreams.md) for DoT, DoH, DoQ, and group strategies.
- **Routing, blocking, and local replies**: See [Examples](/en/examples.md) for ready-to-run configuration templates.
- **Logs, caching, and metrics**: See [Global settings](/en/configuration/global.md).
