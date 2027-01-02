# Installation and deployment

WizDNS ships as prebuilt release archives, multi-architecture Docker images, or source builds. Choose the fastest path for your environment:

```mermaid
flowchart TD
    Start["Choose installation method"] --> Container{"Deploy with containers?"}
    Container -->|Yes| Docker["Pull Docker image (amd64 / arm64)"]
    Container -->|No| Custom{"Need custom toolchain or target?"}
    Custom -->|No| Release["Download GitHub Releases archive"]
    Custom -->|Yes| Source["Build from source (Zig 0.17.1)"]
```

## Prebuilt release packages

Download the matching archive and `SHA256SUMS` from [GitHub Releases](https://github.com/opswill/wizdns/releases), verify the checksum, and extract (Linux x86_64 static musl example):

```sh
curl -fLO https://github.com/opswill/wizdns/releases/latest/download/wizdns-linux-x86_64-musl.tar.gz
curl -fLO https://github.com/opswill/wizdns/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf wizdns-linux-x86_64-musl.tar.gz
cd linux-x86_64-musl
./wizdns --version
```

> The bundled `config.json` in each archive listens on UDP `0.0.0.0:53`, forwards to `223.5.5.5:53`, and enables `debug` logging. For a first local trial, use the `127.0.0.1:5353` configuration in [Quick Start](/en/quick-start.md).

### Official release targets (17)

| OS | Architecture / Runtime | Archive filename |
| --- | --- | --- |
| Linux | x86_64 GNU | `wizdns-linux-x86_64-gnu.tar.gz` |
| Linux | x86_64 musl (static) | `wizdns-linux-x86_64-musl.tar.gz` |
| Linux | ARM64 GNU | `wizdns-linux-aarch64-gnu.tar.gz` |
| Linux | ARM64 musl (static) | `wizdns-linux-aarch64-musl.tar.gz` |
| Linux | RISC-V 64 GNU | `wizdns-linux-riscv64-gnu.tar.gz` |
| Linux | RISC-V 64 musl (static) | `wizdns-linux-riscv64-musl.tar.gz` |
| Linux | ARMv7 GNU (hard-float) | `wizdns-linux-arm-gnueabihf.tar.gz` |
| Linux | ARMv7 musl (hard-float, static) | `wizdns-linux-arm-musleabihf.tar.gz` |
| Linux | x86 (32-bit) GNU | `wizdns-linux-x86-gnu.tar.gz` |
| Linux | x86 (32-bit) musl (static) | `wizdns-linux-x86-musl.tar.gz` |
| FreeBSD | x86_64 | `wizdns-freebsd-x86_64.tar.gz` |
| FreeBSD | ARM64 | `wizdns-freebsd-aarch64.tar.gz` |
| Windows | x86_64 | `wizdns-windows-x86_64.tar.gz` |
| Windows | ARM64 | `wizdns-windows-aarch64.tar.gz` |
| Windows | x86 (32-bit) | `wizdns-windows-x86.tar.gz` |
| macOS | Intel (x86_64) | `wizdns-macos-x86_64.tar.gz` |
| macOS | Apple Silicon (ARM64) | `wizdns-macos-aarch64.tar.gz` |

> Linux musl packages are fully statically linked with no host glibc dependency; GNU packages require a compatible glibc. This table lists official release packages and does not restrict local source-build targets.

## Docker deployment

Official images are published at `ghcr.io/opswill/wizdns` (Alpine Linux, `linux/amd64` and `linux/arm64`, tagged as `vX.Y.Z`, `X.Y.Z`, and `latest`).

### Quick trial with the bundled configuration

The bundled `/etc/wizdns/config.json` listens on UDP `0.0.0.0:53` inside the container, forwards to `223.5.5.5:53`, and enables `debug` console logging. Ensure host UDP port `5353` is free:

```sh
docker run -d --name wizdns -p 127.0.0.1:5353:53/udp ghcr.io/opswill/wizdns:latest
docker logs wizdns
dig @127.0.0.1 -p 5353 example.com A
```

### Mount a custom configuration

In your custom `config.json`, bind listeners to `0.0.0.0:53` (container `127.0.0.1` is reachable only from inside the container). This example publishes on host UDP `1053`:

```sh
docker run -d --name wizdns-custom --restart unless-stopped \
  -p 127.0.0.1:1053:53/udp \
  -v "$(pwd)/config.json:/etc/wizdns/config.json:ro" \
  ghcr.io/opswill/wizdns:latest
dig @127.0.0.1 -p 1053 example.com A
```

> **Container deployment notes**
> - **Publish each protocol separately**: Add `-p 127.0.0.1:1053:53/tcp` before the image name if TCP `53` is enabled. To serve a LAN, replace `127.0.0.1` with the host's LAN IP.
> - **Separate mount permissions**: Mount writable directories for logs and resource caches, and mount certificates and keys read-only (`:ro`). Reference container paths in `config.json`.
> - **Timezone and version pinning**: The image includes `tzdata`. Set `-e TZ=Asia/Shanghai` for logs, daily rotation, and `time_range` rules without an explicit timezone. Pin a specific release tag (such as `v1.2.0`) instead of `latest` in production.

## Serve clients on your LAN

Save the following configuration as `config.json` to serve both UDP and TCP on LAN IP `192.168.1.10:53` and forward queries to `1.1.1.1:53`:

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "lan-udp",
      "protocol": "udp",
      "address": "192.168.1.10",
      "port": 53
    },
    {
      "name": "lan-tcp",
      "protocol": "tcp",
      "address": "192.168.1.10",
      "port": 53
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

- Replace `192.168.1.10` with the server's actual LAN IP.
- Restrict firewall rules so only trusted subnets can reach UDP/TCP port `53`. Enabling TCP ensures clients can retry when a UDP response is truncated.
- Never point WizDNS upstream back to itself or to a router that forwards queries to WizDNS, or you will create a forwarding loop.

After restarting, test both UDP and TCP from another LAN device. Once both return A records, update client DNS or router DHCP settings:

```sh
dig @192.168.1.10 example.com A
dig @192.168.1.10 example.com A +tcp
```

## Run with systemd on Linux

Create a dedicated system user `wizdns`, place the binary at `/usr/local/bin/wizdns`, and save the configuration at `/etc/wizdns/config.json`. Grant `wizdns` read access to the configuration, certificates, and keys, and write access to log and resource cache directories.

Save the unit below as `/etc/systemd/system/wizdns.service` (omit `AmbientCapabilities` if all listeners use ports above 1024):

```ini
[Unit]
Description=WizDNS
After=network.target

[Service]
User=wizdns
WorkingDirectory=/etc/wizdns
ExecStart=/usr/local/bin/wizdns -c /etc/wizdns/config.json
AmbientCapabilities=CAP_NET_BIND_SERVICE
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Enable the service and inspect status and logs:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now wizdns
sudo systemctl status wizdns
sudo journalctl -u wizdns -n 50
```

After editing the configuration, run `sudo systemctl restart wizdns` and re-test queries. Relative paths in the configuration resolve against `WorkingDirectory` (`/etc/wizdns`).

## Install from source

Prerequisites: Zig `0.17.1`, Git, CMake, and Ninja (Windows x86/x86_64 dependencies also require NASM; native macOS requires Xcode Command Line Tools). Run from the repository root:

```sh
zig build deps-fetch
zig build deps
zig build --release=fast -Dcpu=baseline
```

The binary and sample configuration are written to `zig-out/bin/`. See [Build & Packaging](/en/development/build.md) for cross-compilation, managed SDKs, and dependency locks.

## Updates and troubleshooting

> Back up your configuration and resource files before replacing the binary; never overwrite a working configuration with the new archive's sample `config.json`. After upgrading, verify clean startup logs and run a test query.

| Symptom | Checks |
| --- | --- |
| Cannot bind port | Check whether another process uses the port, whether the bind address exists on this host, and whether privileged ports (<1024) have sufficient permissions |
| Configuration fails to load | Fix JSON syntax or field values using the field name and line/column reported in the terminal |
| No upstream response | Verify direct upstream connectivity with the minimal configuration before adding proxies or rules |
| Missing or stale source-build dependencies | Re-run `zig build deps` for the same target; do not edit fingerprint files. See [Build & Packaging](/en/development/build.md) |
