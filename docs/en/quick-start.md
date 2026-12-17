# Quick Start

Start a local-only UDP DNS proxy on `127.0.0.1:5353`, without needing permission to bind port 53.

## 1. Download and extract

Choose an archive matching your OS and CPU from [GitHub Releases](https://github.com/opswill/wizdns/releases). Linux x86_64 can use the musl package:

```sh
curl -fLO https://github.com/opswill/wizdns/releases/latest/download/wizdns-linux-x86_64-musl.tar.gz
tar -xzf wizdns-linux-x86_64-musl.tar.gz
cd linux-x86_64-musl
```

See [Installation](/en/install.md) for other package names. Each archive contains a platform directory; the Windows binary is named `wizdns.exe`.

## 2. Save the configuration

Save the following as `config.json` in the extracted directory. It uses `1.1.1.1:53` as a direct upstream; replace it with a DNS server reachable from your network if needed.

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

> The root `"$schema"` field is only for editor autocompletion and validation (such as in VS Code); WizDNS ignores it at runtime. If editing inside a cloned repository, you can point it to `"./config.schema.json"`.

## 3. Start WizDNS

Linux/macOS:

```sh
./wizdns -c config.json
```

Windows PowerShell:

```powershell
.\wizdns.exe -c .\config.json
```

Keep the terminal running. Press Ctrl+C to stop. If startup fails, first inspect the terminal for configuration, listener or upstream errors.

### CLI options

| Flag | Description |
| --- | --- |
| `-c, --config <path>` | Path to the configuration file (default: `config.json` in the current directory) |
| `-h, --help` | Print CLI help |
| `--version` | Print WizDNS version and the Zig version used to build it |

## 4. Verify a query

Use a DNS query tool in another terminal:

```sh
dig @127.0.0.1 -p 5353 example.com A
```

After receiving a response, point your system or applications at the proxy. Standard system DNS settings normally use port 53 and cannot directly use this example's port 5353. Adjust the listener port and permissions for your environment before switching system DNS.

## Next steps

- Serve your LAN: [Listeners](/en/configuration/listeners.md). Configure access controls when binding beyond localhost.
- Use encrypted upstreams or failover: [Upstreams](/en/configuration/upstreams.md).
- Route by domain, block queries or return custom answers: [Examples](/en/examples.md).
- Configure logs, caches and metrics: [Global settings](/en/configuration/global.md).

If queries get no response, check that the process is running, the query uses the correct port and the upstream is reachable, in that order. Verify the minimal configuration before adding complex rules.
