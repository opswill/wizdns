# 基准测试与内存工具

WizDNS 内置纯本机回环基准测试（`zig build bench`）与离线前后对比器，并附带面向协议栈与内存占用的手动分析工具。基准测试使用临时配置，不进入发布包或 `test-all`。

## 快速运行与改动前后对比

在仓库根目录运行 `zig build bench`（Zig 自动编译目标二进制与驱动，Python 3 / Windows `py -3` 负责执行与报告）：

```sh
# 1. 快速回归（默认 quick 场景，101 项）
zig build bench

# 2. 正式性能对比建议使用 -Doptimize=fast 并多次采样
zig build bench -Doptimize=fast -- proxy --samples 5 --queries 1000 --output .zig-cache/before.jsonl
# 应用代码改动后再次采集到 after.jsonl，再离线对比：
python3 -B tests/bench/report.py compare .zig-cache/before.jsonl .zig-cache/after.jsonl

# 3. 单独运行模块或入站压测
zig build bench -Doptimize=fast -- core --samples 5
zig build bench -Doptimize=fast -Dtest-timeout=3600 -- listener --samples 3 --queries 5000 --output .zig-cache/run.jsonl
```

```mermaid
flowchart TD
  base["基线采集: zig build bench -Doptimize=fast -- proxy --samples 5 --output .zig-cache/before.jsonl"] --> change["应用代码改动并保持相同基准代码与顺序"]
  change --> after["改动后采集: zig build bench -Doptimize=fast -- proxy --samples 5 --output .zig-cache/after.jsonl"]
  after --> cmp["离线对比: python3 -B tests/bench/report.py compare before.jsonl after.jsonl"]
  cmp --> out["校验环境/命中/回源一致性并比较 QPS、P99/P99.9 与 CPU/q"]
```

## 可用场景与常用参数

Zig 构建参数放在 `--` 之前，场景和测量参数放在 `--` 之后（完整选项见 `zig build bench -- --help`）。

### 可用场景

| 命令 | 每轮测量 | 覆盖范围 |
| --- | --- | --- |
| `zig build bench` | 默认 `quick`（101 项） | 14 组代理、21 组入站、9 组上游传输、57 项模块操作 |
| `zig build bench -- proxy` | 14 组 | 对比直连 UDP、规则拦截、本地回复、缓存命中、转发与跨协议路径 |
| `zig build bench -- listener` | 135 组 | 7 协议 × 3 负载 × `W=1/2/4` × `1/4` 客户端，含混合 HTTP、重连与会话恢复 |
| `zig build bench -- upstream` | 16 组 | 7 协议、自动协商 H1/H2 与 7 种双服务器组策略 |
| `zig build bench -- cache` | 17 组 | 默认路由、禁用路径、时间规则、响应继续、命中率、工作集、淘汰、负缓存、过期、陈旧应答与并发竞争 |
| `zig build bench -- core` | 57 项 | 14 个源码模块的代表性内存内操作 |
| `zig build bench -- rules` | 51 项 | 10 万域名索引、资源与内联 CIDR、万值规则构建与匹配、后缀/正则/重叠后缀、转义名称（Zone/hosts/AdGuard/SRS）、标记链与指标开销、时区/EDNS/已校验响应匹配与 `continue` 恢复 |
| `zig build bench -- all` | 290 项 | 依次运行上述六个常规专项（不含 `pressure`） |
| `zig build bench -- pressure` | 129 组 | 单独测量过载与恢复（发生连接关闭等样本失败时返回非零） |

### 常用参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--samples` | `1` | 每项独立计时的轮数，汇总取完整样本的中位数 |
| `--queries` | `100` | 每个网络客户端预热后计时的查询数（重连/会话恢复每轮上限 32；仅用于 DNS 网络场景，不适用于 `core`/`rules`） |
| `--inflight` | `16` | 每个网络客户端的并发窗口（`1..16`；仅用于 DNS 网络场景，不适用于 `core`/`rules`） |
| `--output` | `.zig-cache/bench-<场景>.jsonl` | 原始 JSONL 报告路径，同时生成同前缀 `.summary.csv` 汇总文件 |

## 报告格式与测量注意事项

- **JSONL**：第 1 行记录 Schema 版本、主机、工具链与参数摘要；第 2 行记录执行计划；后续为逐样本记录（含 `/stats` 快照与转发计数）。
- **CSV（`.summary.csv`）**：仅基于完整样本计算中位数 QPS、延迟分位数（按成功样本排序取向上取整名次，成功数少于 100 / 1000 时 p99 / p99.9 分别取观测最大值）、单请求前端 CPU 与峰值 RSS（MiB），同时保留 `submitted`、`completed`、`unfinished`、各类拒绝与队列丢弃诊断列。
- **对比器一致性检查**：版本 3 比较器逐样本核对环境、计划、参数、事件后端、成功与拒绝、`cache_hits`、请求与响应规则次数及实际回源数，输出成功 QPS、P99/P99.9、单请求 CPU 与 RSS 变化及样本区间是否重叠。
- **`rules` 场景顺序**：`resume_10k` 与 `normalized_resume` 均从 10,000 条 A 类型规则的最后一条恢复（分别经通用入口与已规范化入口）；转义名称的 Zone、hosts 与 AdGuard 用例使用独立资源管理器，与长名称用例一同在常规用例之后运行。对比源码性能时，两版须保持相同的基准代码与执行顺序。

> **多 worker UDP 测量提示**：比较启用 `SO_REUSEPORT` 的多 worker UDP 热命中时，先用同一二进制重复测量。即使客户端数等于 worker 数，多个客户端流仍可能哈希到同一 socket。请记录各 worker 的 CPU 或请求分布，仅在负载分布相近的运行间比较 QPS、P99 与单查询 CPU。

## 可选开发与内存账本工具

`tests/tools/` 下的工具需手动运行。内存计量工具面向 Linux x86_64 GNU，运行前先用 `zig build deps-verify` 校验受管理静态库；若缺失或过期，在同步依赖源码后运行 `zig build deps`。

| 工具 | 用途 |
| --- | --- |
| `tests/tools/gen_srs_vectors.zig` | 校验 zlib 往返一致性并生成 SRS 测试向量（`zig run tests/tools/gen_srs_vectors.zig`） |
| `tests/tools/quic_memory_ledger.c` | 测量受管理 `ngtcp2` 的 ROB/RTB 请求字节、排空保留量与峰值 |
| `tests/tools/tls_handshake_memory.c` / `.cc` | 测量 BoringSSL 握手密钥交换、证书链、CA 共享与 SPKI 内存占用 |
| `tests/tools/quic_connection_memory.c` | 测量完整 QUIC/TLS 连接、丢包重传、会话恢复与 BIO 背压的联合内存账本 |
| `tests/tools/quic_native_memory.py` | 验证生产共享 QUIC/H3 字节额度在控制压力下触发 `NOMEM` 并安全关闭 |
| `tests/tools/listener_memory_ledger.py` | 通过 `zig build probe-listener` 挂钩集成回归，汇总应用、BoringSSL、TLS record buffer、PCRE2 与协议库的联合峰值 |
| `tests/tools/qpack_memory_ledger.c` | 测量 `nghttp3` QPACK 编码器/解码器与控制压力的内存上限 |
| `tests/tools/http2_memory_ledger.c` | 测量 `nghttp2` session 与 HPACK 编解码器的原生请求字节 |

从仓库根目录运行示例：

```sh
python3 tests/tools/quic_native_memory.py --output .zig-cache/quic.jsonl
python3 tests/tools/listener_memory_ledger.py --output .zig-cache/listener.jsonl --test-filter=udp_basic_reply_rcode
```

> 两个 Python 脚本都会覆盖指定的输出文件并在同目录保存日志。它们依赖 Python 断言校验计量结果，运行时请勿启用 `-O` 或设置 `PYTHONOPTIMIZE`；编译 C/C++ 计量工具时同样须保留断言，不要定义 `NDEBUG`。

---

相关文档：

- [架构与开发规范](/cn/development/architecture.md)
- [构建与打包](/cn/development/build.md)
- [测试体系](/cn/development/testing.md)
