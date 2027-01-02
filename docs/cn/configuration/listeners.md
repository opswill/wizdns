# 监听器配置（listeners）

`listeners` 用于定义 WizDNS 对外提供 DNS 服务的入口。先按客户端支持的协议选择监听器：普通系统 DNS 建议同时配置 UDP 与 TCP（见[局域网部署](/cn/install.md)）；客户端使用明文 DNS 时，也可以单独配置[加密上游](/cn/configuration/upstreams.md)。

支持以下 5 种协议（`port` 必须显式填写，表中端口仅供参考）：

| 协议 | 常用端口 | 传输层 | 是否需要 `tls` | 说明 |
| --- | --- | --- | --- | --- |
| `udp` | 53 | UDP | 否（禁止配置） | DNS over UDP |
| `tcp` | 53 | TCP | 否（禁止配置） | DNS over TCP（2 字节长度前缀） |
| `dot` | 853 | TCP | 是 | DNS over TLS（RFC 7858） |
| `doh` | 443 | TCP / UDP | 是 | DNS over HTTPS（RFC 8484）；由 `tls.alpn_protocols` 决定启用 HTTP/1.1、HTTP/2 或 HTTP/3 |
| `doq` | 853 | UDP | 是 | DNS over QUIC（RFC 9250） |

---

## 快速开始

以下配置无需 root 权限或证书文件，同时在本机 `127.0.0.1:5353` 开启 UDP 与 TCP 监听：

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-local",
      "protocol": "udp",
      "address": "127.0.0.1",
      "port": 5353
    },
    {
      "name": "tcp-local",
      "protocol": "tcp",
      "address": "127.0.0.1",
      "port": 5353
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-udp-v4",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ]
}
```

保存为 `config.json` 并启动：

```sh
./wizdns -c config.json
```

在另一个终端分别验证 UDP 与 TCP 查询：

```sh
dig @127.0.0.1 -p 5353 example.com A
dig @127.0.0.1 -p 5353 +tcp example.com A
```

两条查询均应返回 `status: NOERROR` 与对应 A 记录。

---

## 请求入口与共享准入流程

同一监听器下的全部 worker 与全部启用传输（例如同时开启 TCP 与 QUIC 的 `doh` 监听器）共享同一份连接准入上限与前台查询并发上限 `query_concurrency`：

```mermaid
flowchart TD
  A["客户端 DNS 请求"] --> B{"DoH ALPN 配置 (tls.alpn_protocols)"}
  B -->|"包含 h2 / http/1.1（或省略）"| C["TCP Stream 端点 (H2 / HTTP/1.1)"]
  B -->|"包含 h3"| D["QUIC 端点 (HTTP/3, 强制 TLS 1.3)"]
  C --> E["独立连接准入 (初始上限 Q)"]
  D --> E
  E --> F["共享查询准入 (query_concurrency = Q, 默认 512)"]
  F --> G["查询流水线 (规则 / 缓存 / 上游)"]
```

---

## 字段参考

### `listeners[*]`

| 字段 | 类型 | 必填 | 默认值 / 范围 | 说明 |
| --- | --- | --- | --- | --- |
| `name` | `string` | 是 | 非空，全局唯一 | 监听器名称，用于日志标识与规则 `listener` 匹配 |
| `protocol` | `string` | 是 | `udp` / `tcp` / `dot` / `doh` / `doq` | 监听协议 |
| `address` | `string` | 是 | IPv4 / IPv6 字面量 | 监听 IP（如 `0.0.0.0`、`127.0.0.1`、`::`），不支持域名 |
| `port` | `integer` | 是 | `0~65535` | 监听端口；`0` 由系统分配空闲端口并在启动日志输出（混合 DoH 的 TCP/UDP 分别分配） |
| `tls` | `object \| null` | 条件必填 | — | `dot` / `doh` / `doq` 必填；`udp` / `tcp` 必须省略或为 `null` |
| `worker_count` | `integer \| null` | 否 | `1~256`；按协议默认（见下） | 单个监听器的 I/O 并行度基数；增加该值不扩大 `query_concurrency` |
| `query_concurrency` | `integer \| null` | 否 | `1~262144`；默认 `512` | 单个监听器的全部 worker 与全部启用传输共享的前台 DNS 查询硬上限 |

省略 `worker_count` 时的协议默认值：

| 监听器类型 | 默认 `worker_count` | 说明 |
| --- | --- | --- |
| `udp` | `1` | `W=1` 时收发与处理内联；`W>1` 在 Linux/FreeBSD 优先使用 reuseport 分片，否则增加独立 socket 收发线程 |
| `tcp` / `dot` / `doq` / 纯 `h3` 的 `doh` | `2` | QUIC 场景单条连接固定由同一 owner 处理 |
| `doh` 流式（`h2` / `http/1.1`） | `4` | 混合 `doh`（同时启用流式与 `h3`）省略时流式取 `4`、`h3` 取 `2`；显式指定时同时覆盖两者 |

### `listeners[*].tls`

| 字段 | 类型 | 必填 | 默认值 / 可选值 | 说明 |
| --- | --- | --- | --- | --- |
| `cert_file` | `string` | 是 | 非空路径 | 服务端证书文件路径（PEM） |
| `key_file` | `string` | 是 | 非空路径 | 服务端私钥文件路径（PEM） |
| `min_version` | `string \| null` | 否 | `"1.2"` / `"1.3"` | 接受的最低 TLS 版本。`dot` 与 `doh` 流式路径默认 TLS 1.2；`doq` 与纯 `h3` 的 `doh` 固定为 TLS 1.3（仅允许省略或设为 `"1.3"`） |
| `alpn_protocols` | `string[] \| null` | 否 | 非空数组（每项 1~255 字节） | 声明的应用层协议列表。`doh` 省略时默认 `["h2", "http/1.1"]`；`doq` 仅支持 `doq`（通常省略）；`dot` 通常省略 |

> `min_version` 控制接受的 TLS 版本下限，`alpn_protocols` 控制应用层协议协商；对 `doh` 而言，`alpn_protocols` 同时决定启用 TCP 流式 DoH、QUIC DoH/3 或两者并行。listener TLS 不支持 mTLS。

---

## 常见协议示例

以下示例使用生产常用端口（非 root 测试可将 `address` 改为 `"127.0.0.1"` 并将端口改为 `5353` / `8853` / `8443`；加密协议需先准备对应的 PEM 证书与私钥文件）：

<!-- tabs:start -->

#### **UDP**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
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
        "name": "ali-udp-v4",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ]
}
```

#### **TCP**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "tcp-main",
      "protocol": "tcp",
      "address": "0.0.0.0",
      "port": 53
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-udp-v4",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ]
}
```

#### **DoT**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "dot-main",
      "protocol": "dot",
      "address": "0.0.0.0",
      "port": 853,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "min_version": "1.2"
      }
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-udp-v4",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ]
}
```

#### **DoH（HTTP/2 + HTTP/1.1）**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "doh-main",
      "protocol": "doh",
      "address": "0.0.0.0",
      "port": 443,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "min_version": "1.2",
        "alpn_protocols": ["h2", "http/1.1"]
      }
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-udp-v4",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ]
}
```

#### **DoH（仅 HTTP/3）**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "doh-h3-main",
      "protocol": "doh",
      "address": "0.0.0.0",
      "port": 443,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "min_version": "1.3",
        "alpn_protocols": ["h3"]
      }
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-udp-v4",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ]
}
```

#### **DoH（HTTP/3 + HTTP/2 + HTTP/1.1）**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "doh-mixed",
      "protocol": "doh",
      "address": "0.0.0.0",
      "port": 443,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "min_version": "1.2",
        "alpn_protocols": ["h3", "h2", "http/1.1"]
      }
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-udp-v4",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ]
}
```

#### **DoQ**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "doq-main",
      "protocol": "doq",
      "address": "0.0.0.0",
      "port": 853,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem"
      }
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-udp-v4",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ]
}
```

#### **多协议组合（全协议）**

```json
{
  "$schema": "https://raw.githubusercontent.com/opswill/wizdns/main/config.schema.json",
  "listeners": [
    {
      "name": "udp-main",
      "protocol": "udp",
      "address": "0.0.0.0",
      "port": 53
    },
    {
      "name": "tcp-main",
      "protocol": "tcp",
      "address": "0.0.0.0",
      "port": 53
    },
    {
      "name": "dot-main",
      "protocol": "dot",
      "address": "0.0.0.0",
      "port": 853,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "min_version": "1.2"
      }
    },
    {
      "name": "doq-main",
      "protocol": "doq",
      "address": "0.0.0.0",
      "port": 853,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem"
      }
    },
    {
      "name": "doh-main",
      "protocol": "doh",
      "address": "0.0.0.0",
      "port": 443,
      "tls": {
        "cert_file": "certs/fullchain.pem",
        "key_file": "certs/privkey.pem",
        "alpn_protocols": ["h3", "h2", "http/1.1"]
      }
    }
  ],
  "upstreams": [
    {
      "server": {
        "name": "ali-udp-v4",
        "protocol": "udp",
        "address": "223.5.5.5",
        "port": 53
      }
    }
  ]
}
```

<!-- tabs:end -->

---

## 进阶细节与容量调优

### 行为约定与绑定冲突规则

- `listeners` 必须是数组，且至少配置一个监听器；`name` 必须全局唯一。
- `address` 仅支持 IPv4/IPv6 字面量，不支持域名。
- `udp` / `tcp` 不支持配置 `tls`（必须省略或设为 `null`）；`dot` / `doh` / `doq` 必须配置 `tls`，且 `tls.cert_file` 与 `tls.key_file` 必须同时配置。
- `doq` 以及 `tls.alpn_protocols` 仅包含 `h3` 的 `doh` 监听器固定使用 TLS 1.3，`tls.min_version` 仅允许省略或设为 `"1.3"`。
- 服务端仅通过无状态 session tickets 恢复 TLS 会话，不保留按历史连接积累的 session-ID 缓存；未使用 tickets 的客户端仍可完成完整握手。
- 绑定冲突按传输层协议族判断：
  - **TCP 族**：`tcp` / `dot` / `doh`（stream）以及 `global.metrics` 不能在同一重叠 `address:port` 同时监听。
  - **UDP 族**：`udp` / `doh`（H3）/ `doq` 不能在同一重叠 `address:port` 同时监听。
  - 同一个 `doh` 监听器可根据 `tls.alpn_protocols` 同时占用 TCP 与 UDP。
  - 通配地址（`0.0.0.0` / `::`）会与同端口的具体地址视为冲突；IPv4 映射的 IPv6（`::ffff:a.b.c.d`）会按 IPv4 参与冲突检查；`port: 0` 由操作系统动态分配，不触发静态冲突校验。

### 各协议实现要点

- **`udp`**：标准 DNS over UDP，不支持 `tls`。
- **`tcp`**：标准 DNS over TCP（2 字节长度前缀），支持同连接复用处理多条请求，不支持 `tls`。
- **`dot`**：DNS over TLS（RFC 7858），默认最低 TLS 1.2，`tls.alpn_protocols` 通常省略。
- **`doh`**：DNS over HTTPS（RFC 8484）：
  - 请求路径为 `/dns-query`：GET 使用 `/dns-query?dns=<base64url-no-pad>`，POST 使用 `Content-Type: application/dns-message`。
  - 无效 DNS 请求返回 HTTP `400`；资源不足时可能返回 `503` 或关闭连接，客户端应视为查询失败。
  - `tls.alpn_protocols` 常见写法：
    - 省略或 `["h2", "http/1.1"]`：仅启用 TCP，HTTP/2 优先并兼容 HTTP/1.1。
    - `["h2"]`：仅提供 HTTP/2，仅支持 HTTP/1.1 的客户端会被断开。
    - `["h3"]`：仅启用 QUIC 上的 DoH/3（强制 TLS 1.3）。
    - `["h3", "h2", "http/1.1"]`：同时启用 HTTP/3 与 TCP 上的 DoH；TCP 按列表顺序仅协商 `h2` / `http/1.1`，`h3` 不参与 TCP 协商。
- **`doq`**：DNS over QUIC（RFC 9250），固定使用 TLS 1.3 与 `doq` ALPN：
  - 仅开放客户端双向流，每个 stream 只接受一条带长度前缀的完整 DNS 查询，收到 FIN 后处理；多余或截断数据会被拒绝。
  - 客户端重置 stream 时立即取消该查询并停止响应发送。

### 如何判断并发瓶颈

建议先使用默认配置。每个监听器的 `query_concurrency` 默认为 `512`，由该监听器的全部工作线程和全部启用传输共享；例如混合 DoH 监听器已有 400 个 H2 查询在途时，最多还能并发接收 112 个查询。缓存命中、规则直答以及 `continue`（保留原名额）同样占用查询名额；连接准入使用独立共享上限（初始值同为 `query_concurrency`）。

| 现象 | 检查与处理 |
| --- | --- |
| 新连接被拒绝，活动查询却很少 | 检查空闲连接与 TLS 握手。连接名额独立于查询名额，查询完成后连接可能仍保持打开。 |
| H2、H3 或 DoQ 连接中断 | 在 `/stats` 的 `connections.runtime` 中查看流和 QUIC 资源拒绝次数。慢速上传、等待发送或确认的流也占用共享流槽。 |
| 转发变慢，本地回答正常 | 对照[上游配置](/cn/configuration/upstreams.md)的拒绝与超时。增大监听器并发不会扩大上游容量。 |
| CPU 集中在少量线程 | 在相同负载下单独调整 `worker_count`，对比吞吐、延迟与 CPU。单条 QUIC 连接始终由同一线程处理。 |

通过[监控指标](/cn/configuration/metrics.md)对比同一时间窗口内的计数增量；每次只修改一项并重启后复测。

---

## 常见错误

- **缺少 `tls` 或证书字段**：`dot` / `doh` / `doq` 未配置 `tls`，或缺少 `cert_file` / `key_file`。
- **明文协议误配 `tls`**：`udp` / `tcp` 配置了非空的 `tls` 对象。
- **TLS 版本不合法**：listener `min_version` 填了 `"1.0"` / `"1.1"`，或对 `doq` / 纯 `h3` 的 `doh` 填写了 `"1.2"`。
- **ALPN 配置无效**：`tls.alpn_protocols` 设为空数组 `[]`，或在 `doh` 中填写了非 `http/1.1` / `h2` / `h3` 值。
- **监听器名称重复**：多个 `listeners[*].name` 使用了相同名称。
- **地址写成域名**：`listeners[*].address` 仅支持 IPv4/IPv6 字面量。
- **端口冲突**：同传输族（含 `global.metrics` 的 TCP 端口）在重叠 `address:port` 重复监听。
