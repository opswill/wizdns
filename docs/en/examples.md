# Examples

Complete configuration templates for common scenarios, ready to copy.

Save a template as `config.json`, then start with `wizdns -c config.json`. Adjust paths and addresses for your environment when a template requires certificates, local resource files or a SOCKS5 proxy.

The repository root `config.json` also provides a UDP listener with one upstream. See [Installation](/en/install.md) for Linux systemd service notes.

---

## Configuration templates

<!-- tabs:start -->

#### **Minimal configuration**

A UDP listener and one upstream, the simplest working configuration:

```json
{
    "$schema": "./config.schema.json",
    "listeners": [
        {
            "name": "udp-main",
            "protocol": "udp",
            "address": "0.0.0.0",
            "port": 53
        }
    ],
    "upstreams": [
        {
            "server": {
                "name": "ali-udp",
                "protocol": "udp",
                "address": "223.5.5.5",
                "port": 53
            }
        }
    ]
}
```

#### **DoH listener**

Serve DoH clients (requires a TLS certificate):

```json
{
    "$schema": "./config.schema.json",
    "listeners": [
        {
            "name": "doh-main",
            "protocol": "doh",
            "address": "0.0.0.0",
            "port": 443,
            "tls": {
                "cert_file": "/path/to/fullchain.pem",
                "key_file": "/path/to/privkey.pem",
                "alpn_protocols": ["h2", "http/1.1"]
            }
        }
    ],
    "upstreams": [
        {
            "server": {
                "name": "ali-udp",
                "protocol": "udp",
                "address": "223.5.5.5",
                "port": 53
            }
        }
    ]
}
```

#### **China and international routing**

Route by domain suffix: `.cn` names use `ali-udp`; other requests use `cf-doh`.

```json
{
    "$schema": "./config.schema.json",
    "listeners": [
        {
            "name": "udp-main",
            "protocol": "udp",
            "address": "0.0.0.0",
            "port": 53
        }
    ],
    "upstreams": [
        {
            "server": {
                "name": "ali-udp",
                "protocol": "udp",
                "address": "223.5.5.5",
                "port": 53
            }
        },
        {
            "server": {
                "name": "cf-doh",
                "protocol": "doh",
                "address": "1.1.1.1",
                "port": 443,
                "tls": {
                    "server_name": "cloudflare-dns.com",
                    "alpn_protocols": ["h2"]
                }
            }
        }
    ],
    "default_upstream": "cf-doh",
    "rules": [
        {
            "name": "china-domains",
            "request": [
                {
                    "match": {
                        "qname": {
                            "suffix": [".cn", ".com.cn"]
                        }
                    },
                    "actions": [
                        {
                            "forward": {
                                "upstream": "ali-udp"
                            }
                        }
                    ]
                }
            ]
        }
    ]
}
```

#### **Ad blocking**

Block ad domains using a remote domain list:

```json
{
    "$schema": "./config.schema.json",
    "listeners": [
        {
            "name": "udp-main",
            "protocol": "udp",
            "address": "0.0.0.0",
            "port": 53
        }
    ],
    "upstreams": [
        {
            "server": {
                "name": "ali-udp",
                "protocol": "udp",
                "address": "223.5.5.5",
                "port": 53
            }
        }
    ],
    "rules": [
        {
            "name": "block-ads",
            "request": [
                {
                    "match": {
                        "qname": {
                            "resource": ["ad-domains"]
                        }
                    },
                    "actions": [
                        {
                            "reject": {
                                "rcode": "NXDOMAIN"
                            }
                        }
                    ]
                }
            ]
        }
    ],
    "resources": [
        {
            "name": "ad-domains",
            "type": "remote",
            "format": "adguard",
            "source": {
                "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
                "update_interval": "24h",
                "cache_path": ".cache/resources"
            }
        }
    ]
}
```

#### **Upstream failover**

Switch to a backup when the primary upstream fails:

```json
{
    "$schema": "./config.schema.json",
    "listeners": [
        {
            "name": "udp-main",
            "protocol": "udp",
            "address": "0.0.0.0",
            "port": 53
        }
    ],
    "default_upstream": "failover-group",
    "upstreams": [
        {
            "server": {
                "name": "ali-udp",
                "protocol": "udp",
                "address": "223.5.5.5",
                "port": 53
            }
        },
        {
            "server": {
                "name": "cf-dot",
                "protocol": "dot",
                "address": "1.1.1.1",
                "port": 853,
                "tls": {
                    "server_name": "cloudflare-dns.com"
                }
            }
        },
        {
            "group": {
                "name": "failover-group",
                "members": ["ali-udp", "cf-dot"],
                "strategy": "failover"
            }
        }
    ]
}
```

#### **Local Hosts overrides**

Answer from a local hosts file, forwarding misses upstream:

```json
{
    "$schema": "./config.schema.json",
    "listeners": [
        {
            "name": "udp-main",
            "protocol": "udp",
            "address": "0.0.0.0",
            "port": 53
        }
    ],
    "upstreams": [
        {
            "server": {
                "name": "ali-udp",
                "protocol": "udp",
                "address": "223.5.5.5",
                "port": 53
            }
        }
    ],
    "rules": [
        {
            "name": "local-hosts",
            "request": [
                {
                    "match": {
                        "qname": {
                            "resource": ["my-hosts"]
                        }
                    },
                    "actions": [
                        {
                            "reply": {
                                "rcode": "NOERROR",
                                "resource": "my-hosts"
                            }
                        }
                    ]
                }
            ]
        }
    ],
    "resources": [
        {
            "name": "my-hosts",
            "type": "local",
            "format": "hosts",
            "source": {
                "path": "/etc/hosts",
                "auto_reload": true,
                "watch_interval": "5m"
            }
        }
    ]
}
```

<!-- tabs:end -->

---

## Troubleshooting

| Problem | Checks |
|---|---|
| Startup failure | Check field spelling and types, and the reported line/column |
| TLS connection failure | Check certificate and private key paths and listener protocol settings |
| No query response | Remove rules first and verify upstream connectivity |
| Rules have no effect | Enable `debug` logs to inspect matching and action execution |
| Remote resource loading fails | Check URL, proxy and cache directory permissions; first startup without a valid cache requires a successful download |
