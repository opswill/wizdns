#### 监听器配置（listeners）

`listeners` 用于定义 WizDNS 对外提供 DNS 服务的入口。

支持以下协议。`port` 必须显式填写，表中端口仅供参考：

| 协议 | 常用端口 | 是否需要 tls | 说明 |
|---|---|---|---|
| `udp` | 53 | 否 | DNS over UDP |
| `tcp` | 53 |	 否 | DNS over TCP |
| `dot` | 853 | 是 | DNS over TLS |
| `doh` | 443 | 是 | DNS over HTTPS；通过 `tls.alpn_protocols` 决定启用 HTTP/1.1、HTTP/2、HTTP/3 |
| `doq` | 853 | 是 | DNS over QUIC |

---

#### 一、行为约定

- `listeners` 必须是数组，且至少有一个监听器。
- `name` 必须全局唯一（用于日志与排障标识）。
- `address` 仅支持 IP （IPv4/IPv6），不支持域名。
- `dot` / `doh` / `doq` 必须配置 `tls`。
- `dot` / `doh` / `doq` 的 `tls.cert_file` 与 `tls.key_file` 必须同时配置。
- 绑定冲突按“传输层协议族”判断：
	- TCP 族：`tcp` / `dot` / `doh(stream)` 不能在同一 `address:port` 同时监听
	- UDP 族：`udp` / `doh(h3)` / `doq` 不能在同一 `address:port` 同时监听
	- 同一个 `doh` listener 可根据 `tls.alpn_protocols` 同时占用 TCP 与 UDP

---

#### 二、结构示例

```json
{
	"$schema": "./config.schema.json",
	"listeners": [
		{
			"name": "udp-main",
			"protocol": "udp",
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
			"name": "doh-main",
			"protocol": "doh",
			"address": "0.0.0.0",
			"port": 443,
			"tls": {
				"cert_file": "certs/fullchain.pem",
				"key_file": "certs/privkey.pem",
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

---

#### 三、`listeners[*]` 字段说明

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `name` | `string` | 是 | 监听器名称（全局唯一，用于日志标识） |
| `protocol` | `string` | 是 | `udp` / `tcp` / `dot` / `doh` / `doq` |
| `address` | `string` | 是 | 监听 IP（仅支持 IPv4/IPv6 字面量） |
| `port` | `integer` | 是 | 监听端口（0~65535）；0 由系统分配，实际地址见启动日志。DoH 同时启用 TCP/UDP 时分别分配 |
| `tls` | `object \| null` | 条件必填 | `dot` / `doh` / `doq` 必填 |
| `worker_count` | `integer` | 否 | 单个监听器的 I/O 并行度基数，范围 `1~256`，省略时按协议取默认值：UDP=`1`、TCP/DoT/DoQ/DoH3=`2`、DoH 流式（H1/H2）=`4`（混合 DoH 省略时流式取 `4`、H3 取 `2`） |
| `query_concurrency` | `integer` | 否 | 全部 worker、全部启用传输共享的前台 DNS 查询硬上限，范围 `1~262144`，默认 `512` |

---

#### 四、`tls` 字段说明

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `cert_file` | `string` | 是 | 服务端证书文件路径（PEM）。 |
| `key_file` | `string` | 是 | 服务端私钥文件路径（PEM）。 |
| `min_version` | `string \| null` | 否 | TLS 版本下限：控制 listener 接受的最低 TLS 版本。`dot` 默认按 TLS 1.2 处理；`doq` 固定为 TLS 1.3；`doh` 的 stream 路径默认按 TLS 1.2 处理，H3 路径固定使用 TLS 1.3。 |
| `alpn_protocols` | `string[] \| null` | 否 | ALPN 协议列表：控制 listener 支持的应用层协议。`protocol = "doh"` 时决定提供哪些 HTTP 版本；TCP 按列表顺序协商 `http/1.1` / `h2`，QUIC 单独协商 `h3`。`doq` 由实现固定协商；`dot` 通常无需配置。 |

> 说明：listener 侧的 `min_version` 决定 TLS 版本下限，`alpn_protocols` 决定应用层协议协商；对 `doh` 而言，`alpn_protocols` 还直接决定是启用 stream DoH、DoH/3，还是两者同时启用。listener TLS 不支持 mTLS。

服务端通过无状态 session tickets 恢复 TLS 会话，不保存按历史连接积累的 session-ID 缓存；未使用 tickets 的客户端仍可完成完整握手。

---

#### 五、协议差异与容量设置

##### 1）`udp`

- 标准 DNS over UDP。
- 不使用 `tls`。

##### 2）`tcp`

- 标准 DNS over TCP（2 字节长度前缀）。
- 同一连接可复用处理多个请求。
- 不使用 `tls`。

##### 3）`dot`

- DNS over TLS（RFC 7858）。
- 必须配置 `tls.cert_file` 与 `tls.key_file`。
- 使用 TLS 监听（默认最低版本为 TLS 1.2，除非显式设置 `min_version`）。
- `tls.alpn_protocols` 非必需，通常可省略。

##### 4）`doh`

- DNS over HTTPS（RFC 8484）。
- 必须配置 `tls.cert_file` 与 `tls.key_file`。
- 请求路径使用 `/dns-query`：
	- GET：`/dns-query?dns=<base64url-no-pad>`
	- POST：`Content-Type: application/dns-message`
- 无效 DNS 请求返回 HTTP `400`；资源不足时可能返回 `503` 或关闭连接。客户端应将这些情况视为查询失败。
- `tls.alpn_protocols` 决定监听器提供哪些 HTTP 版本：
	- 省略时默认启用 `h2` + `http/1.1`
	- 包含 `http/1.1` / `h2` 时，启用 TCP 上的 DoH 服务
	- 包含 `h3` 时，启用 QUIC 上的 HTTP/3 服务
	- TCP 仅协商列表中的 `h2` / `http/1.1`，保留其先后顺序；`h3` 不参与 TCP 协商。客户端分别选择 TCP 或 QUIC，列表顺序不表示两种传输之间自动切换。
- 常见写法：
	- `["h2", "http/1.1"]`：HTTP/2 优先，同时兼容 HTTP/1.1
	- `["h2"]`：仅提供 HTTP/2。只支持 HTTP/1.1 的客户端会被断开。需要兼容时，在同一个 TCP listener 加入 `http/1.1`，可保留独立的 H3 listener。
	- `["h3"]`：仅启用 DoH/3
	- `["h3", "h2", "http/1.1"]`：同时启用 HTTP/3 与 TCP 上的 DoH；TCP 上优先 HTTP/2

##### 5）`doq`

- DNS over QUIC（RFC 9250）。
- 必须配置 `tls.cert_file` 与 `tls.key_file`。
- QUIC 场景固定使用 TLS 1.3；ALPN 由实现固定协商为 `doq`（无需配置 `tls.alpn_protocols`）。
- 每个 stream 只接受一条带长度前缀的完整 DNS 查询，收到 FIN 后处理；多余或截断的数据会被拒绝。
- 客户端重置 stream 时取消该查询并停止其响应发送。

##### 6）并发限制与过载

- `query_concurrency` 是一个配置 listener 的共享查询硬上限，包含全部 worker 和启用的传输；混合 DoH 的 H1/H2/H3 合计使用同一预算。缓存命中、规则直接回复和转发都计入，continue 保留同一名额，后台 refresh 使用独立预算。
- 连接存储使用独立的共享名额，初始上限同为 Q；排队、TLS 握手和空闲复用连接均占用，直到连接最终销毁。混合 DoH 的 TCP 与 H3 共用该连接预算；查询完成不释放连接名额。流式入口与 H1/H2 交接队列共用槽池，不按 W 平均切片。
- H2 的接收中、等待查询和等待发送的 stream 共用 listener 级有界存储；慢速上传或响应背压可能在活动查询未满 Q 时耗尽存储并关闭相关连接。通过 `wizdns_listener_runtime_h2_stream_capacity`、`wizdns_listener_runtime_h2_stream_used` 和 `wizdns_listener_runtime_h2_stream_rejected_total` 区分这类存储压力。
- DoQ/H3 的请求 stream 从打开、接收、查询到等待发送/ACK、关闭回收，共用 listener 级有界存储，不按连接分别分配 Q。该存储耗尽会关闭触发压力的连接，其他连接仍可推进；通过 `wizdns_listener_runtime_quic_stream_capacity`、`wizdns_listener_runtime_quic_stream_used` 和 `wizdns_listener_runtime_quic_stream_rejected_total` 观察，查询 Q 仍独立计数。
- DoQ/H3 的 `ngtcp2` / `nghttp3` 原生分配另有 listener 共享字节上限：20 MiB 加每个稳定 stream 槽 128 KiB（槽数为 2Q），不按 worker 或连接复制，也不预分配这笔内存。即使查询 Q 未满，控制包、握手或重传也可能耗尽该额度并使相关连接创建失败或关闭；`quic_native_*` 指标区分此类压力。该额度不包含 TLS 或整个进程内存。
- QUIC 乱序 stream ID 的历史区间也共用 listener 级有界存储。请求完成后，未填平空洞的区间继续占用；填平空洞或连接销毁才释放，耗尽会关闭触发压力的连接。它与活动请求槽、查询 Q 分别计数，通过 `wizdns_listener_runtime_quic_id_range_capacity`、`wizdns_listener_runtime_quic_id_range_used`、`wizdns_listener_runtime_quic_id_range_rejected_total` 观察。
- `worker_count` 控制流式 listener 的处理并行度。TCP/DoT 与 DoH stream 均使用 W 个 poller 另加 1 个 accept 线程（DoH stream 在同一组 W 个 poller 线程内原地完成 TLS ALPN 路由与 HTTP/1.1 / HTTP/2 连接驱动，未启用的 HTTP 版本不分配对应协议状态）。省略 `worker_count` 时，DoH 流式默认 W=4（共 5 线程），混合 DoH 中的 H3 仍独立默认 W=2（3 线程）；显式设置 `worker_count` 时同时覆盖流式与 H3。
- UDP 默认 `worker_count = 1`，收发与查询共用一条线程。配置 `W > 1` 时：在支持内核 UDP `SO_REUSEPORT` 四元组哈希负载均衡的平台（Linux、FreeBSD）上，每个 worker 绑定独立 `SO_REUSEPORT` socket 并内联处理（共 W 条线程、零跨线程移交）；在 macOS/Windows 等平台上则按 datagram 轮询分给 W 个查询 owner（共 W+1 条线程）。排队查询计入共享 Q，响应从原接收 socket 发出。
- DoH3 和 DoQ 各使用 W 个连接 owner。同一连接的 Initial、重传、Retry 后续报文、所有 CID 和 stream 固定到同一 owner；W=1 与 socket 收发共用一条线程，W>1 为 W 个连接线程加 1 个 socket 收发线程。所有 owner 共享查询 Q、连接和 stream 存储，不按 W 平均切分。发送快照另有共享上限；W 不保证单连接跨线程执行或吞吐线性增加。
- 容量不足时，新连接或请求可能被拒绝。通过 `/metrics` 和 `/stats` 的 listener 拒绝计数判断是否需要调整容量。
- 入站容量与单个上游的查询预算独立配置；提高 listener 容量不会自动提高上游并发。

##### 7）性能调优：`worker_count` 与 `query_concurrency`

`worker_count` 决定处理并行度，`query_concurrency` 独立决定前台在途查询上限。W 大于 Q 合法，不会自动缩小 W 或放大 Q。

- `worker_count` 控制 I/O 并行度——值越大，能同时处理请求的线程越多。
- `query_concurrency` 控制同时处理中的查询数上限——超过后新请求会被拒绝。

> listener 准入限制它能产生多少前台查询，但不配置或扩大 upstream 的独立预算。所有 listener、group 子请求和 refresh 共享目标 server 的 `query_concurrency`；一条 group race 查询可能占用多个 server 的名额。

**建议配置**

| 机器规模 | CPU | 内存 | `worker_count` | `query_concurrency` | 适用场景 |
|---|---|---|---|---|---|
| **小型** | 1~2 核 | 256MB~512MB | `1` | `128~256` | 家庭网关、NAS、软路由，客户端 < 50 |
| **中型** | 2~4 核 | 1GB~4GB | `2` | `512~1024` | 企业内网 DNS、VPS 自建，客户端数十到数百 |
| **大型** | 4~8+ 核 | 4GB~16GB+ | `4~8` | `1024~4096` | 公共 DNS、高并发网关，客户端数百到数千 |

**调优方法**

- 先根据 CPU 核数设 `worker_count`（一般不超过核数），再按并发量设 `query_concurrency`。
- 观察 `/metrics` 中的 `wizdns_listener_runtime_rejected_connections_total`、`wizdns_listener_runtime_rejected_ingress_queue_total` 和 `wizdns_listener_runtime_rejected_result_queue_total`，区分连接、请求接收和响应交付压力。
- CPU 空闲但延迟偏高时，结合上游预算拒绝、延迟和超时指标检查上游与网络，避免只增加 listener 容量。
- 增加 `worker_count` 会增加线程与调度开销；以实际负载下的吞吐、延迟和 CPU 占用判断收益。
- 同时启用多个 listener 时，线程和查询预算分别累加；结合实际启用的传输计算线程数。

---

#### 六、完整示例

<!-- tabs:start -->

#### **udp**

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
				"name": "ali-udp-v4",
				"protocol": "udp",
				"address": "223.5.5.5",
				"port": 53
			}
		}
	]
}
```

#### **tcp**

```json
{
	"$schema": "./config.schema.json",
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

#### **dot**

```json
{
	"$schema": "./config.schema.json",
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

#### **doh**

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

#### **doh（h3 only）**

```json
{
	"$schema": "./config.schema.json",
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

#### **doq**

```json
{
	"$schema": "./config.schema.json",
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

<!-- tabs:end -->

---

#### 七、常见错误

- **缺少 tls**：`dot` / `doh` / `doq` 未配置 `tls`。
- **证书字段缺失**：`dot` / `doh` / `doq` 缺少 `cert_file` 或 `key_file` 会校验失败。
- **监听器名称重复**：多个 `listeners[*].name` 使用同一值。
- **地址写成域名**：`listeners.address` 仅支持 IP 字面量。
- **端口冲突**：同协议族在相同 `address:port` 重复监听。
