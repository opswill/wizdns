# 基准测试与内存工具

本页介绍如何使用 WizDNS 内置的本机基准测试（`zig build bench`）以及面向协议/内存分析的可选手动工具。

## 1. 本机基准测试（`zig build bench`）

在仓库根目录运行 `zig build bench`。Zig 会自动编译所选目标的产品二进制与测量程序，Python 3（Windows 下使用 `py -3`）负责参数解析、执行和生成报告。基准测试仅使用本机回环和临时配置，不进入产品发布包或 `test-all`。

### 可用场景

| 命令 | 每轮测量 | 适用场景 |
| --- | --- | --- |
| `zig build bench` | 默认 `quick`（101 项） | 14 组代理、21 组入站、9 组上游传输、57 项模块操作 |
| `zig build bench -- proxy` | 14 组 | 对比直连 UDP、规则拦截、本地回复、缓存命中、转发与跨协议路径 |
| `zig build bench -- listener` | 135 组 | 七协议 × 三种负载 × W=1/2/4 × 1/4 客户端，含混合 HTTP、重连与会话恢复 |
| `zig build bench -- upstream` | 16 组 | 七协议、自动协商 H1/H2 与七种双服务器组策略 |
| `zig build bench -- cache` | 17 组 | 命中率、工作集、淘汰、负缓存、过期、陈旧应答与并发竞争 |
| `zig build bench -- core` | 57 项 | 14 个源码模块的代表性操作 |
| `zig build bench -- rules` | 51 项 | 十万域名索引、资源与内联 CIDR、单步万值与多步域名规则、混合后缀与正则、重复和多资源引用、长短标记链、指标开销、万值构建、跳过前序规则、重叠后缀、交替时区和响应分区、规范化入口命中与未命中、continue 恢复、EDNS 字段、普通与转义名称缓存未命中、SRS 后缀命中与转义点未命中、十万值长名称未命中、长后缀命中、Zone/hosts/AdGuard 转义名称命中、已校验响应匹配 |
| `zig build bench -- all` | 290 项 | 依次运行上述六个常规专项 |
| `zig build bench -- pressure` | 129 组 | 单独测量过载与恢复（发生连接关闭等样本失败时返回非零） |

`rules` 的 `resume_10k` 和 `normalized_resume` 都从 10,000 条 A 类型规则中的最后一条恢复，分别调用通用入口和已规范化入口。转义名称的 Zone、hosts 和 AdGuard 用例使用独立的资源管理器，和长名称用例一起放在常规用例之后。对比源码性能时，两版应使用相同的基准代码和执行顺序。

### 常用参数

Zig 构建参数放在 `--` 之前，场景和测量参数放在 `--` 之后（完整选项见 `zig build bench -- --help`）：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--samples` | `1` | 每项独立计时的轮数，汇总取完整样本的中位数 |
| `--queries` | `100` | 每个网络客户端预热后计时的查询数（重连/会话恢复每轮上限 32） |
| `--inflight` | `16` | 每个网络客户端的并发窗口（`1~16`） |
| `--output` | `.zig-cache/bench-<场景>.jsonl` | 原始 JSONL 报告路径，同时生成 `.summary.csv` 汇总文件 |

```sh
# 正式性能对比建议使用 -Doptimize=fast 并多次采样
zig build bench -Doptimize=fast -- core --samples 5
zig build bench -Doptimize=fast -- upstream --queries 1000 --inflight 12
zig build bench -Doptimize=fast -Dtest-timeout=3600 -- listener --samples 3 --queries 5000 --output .zig-cache/run.jsonl
```

### 改动前后离线对比

改动前后分别运行并输出到不同文件：

```sh
zig build bench -Doptimize=fast -- proxy --samples 5 --queries 1000 --output .zig-cache/before.jsonl
# 应用代码改动后再次运行，输出到 .zig-cache/after.jsonl
python3 -B tests/bench/report.py compare .zig-cache/before.jsonl .zig-cache/after.jsonl
```

比较多 worker UDP 热命中时，先用同一二进制重复测量。启用 `SO_REUSEPORT` 后，多个客户端流可能落到同一个 socket。记录每个 worker 的 CPU 用量或请求量，按负载分布比较 QPS、P99 和单查询 CPU。客户端数等于 worker 数并不保证均匀分流。

比较器逐样本核对环境、计划、参数、事件后端、成功与拒绝、`cache_hits`、请求与响应规则次数及实际回源数。报告使用版本 3。缓存场景包括默认路由、禁用路径、时间规则和响应继续。分别观察成功 QPS、P99/P99.9 和每请求 CPU。

### 报告文件说明

- **JSONL**：第 1 行记录版本、主机、工具链与参数摘要；第 2 行记录执行计划；后续为逐样本记录（含 `/stats` 快照与转发计数）。
- **CSV（`.summary.csv`）**：仅用完整样本计算中位数 QPS、延迟分位数（按成功样本排序取向上取整的名次，少于 100 或 1000 次时 p99 或 p99.9 分别取最大值）、单请求前端 CPU 与峰值 RSS（MiB），同时保留 `submitted`、`completed`、`unfinished`、各类拒绝与队列丢弃诊断列。

## 2. 可选开发与内存账本工具

`tests/tools/` 下的工具需要手动运行。内存计量工具面向 Linux x86_64 GNU。使用 `zig build deps-verify` 校验依赖。若受管理的静态库缺失或已过期，在同步依赖源码后运行 `zig build deps`。

| 工具 | 用途 |
| --- | --- |
| `tests/tools/gen_srs_vectors.zig` | 校验 zlib 往返一致性并生成 SRS 测试向量（`zig run tests/tools/gen_srs_vectors.zig`） |
| `tests/tools/quic_memory_ledger.c` | 测量受管理 `ngtcp2` 的 ROB/RTB 请求字节、排空保留量与峰值 |
| `tests/tools/tls_handshake_memory.c` / `.cc` | 测量 BoringSSL 握手密钥交换、证书链、CA 共享与 SPKI 内存占用 |
| `tests/tools/quic_connection_memory.c` | 测量完整 QUIC/TLS 连接、丢包重传、会话恢复与 BIO 背压的联合内存账本 |
| `tests/tools/quic_native_memory.py` | 验证生产共享 QUIC/H3 字节额度在控制压力下触发 `NOMEM` 并安全关闭 |
| `tests/tools/listener_memory_ledger.py` | 挂钩真实集成回归，汇总应用、BoringSSL、TLS record buffer、PCRE2 与协议库的联合峰值 |
| `tests/tools/qpack_memory_ledger.c` | 测量 `nghttp3` QPACK 编码器/解码器与控制压力的内存上限 |
| `tests/tools/http2_memory_ledger.c` | 测量 `nghttp2` session 与 HPACK 编解码器的原生请求字节 |

从仓库根目录运行以下示例。两个脚本都会覆盖指定的输出文件，并在同一目录保存日志。它们依赖 Python 断言校验计量结果，请关闭 `-O` 和 `PYTHONOPTIMIZE`。编译 C 和 C++ 计量工具时也要保留断言，不要定义 `NDEBUG`。

```sh
python3 tests/tools/quic_native_memory.py --output .zig-cache/quic.jsonl
python3 tests/tools/listener_memory_ledger.py --output .zig-cache/listener.jsonl --test-filter=udp_basic_reply_rcode
```

---

相关文档：

- [架构与开发规范](/cn/development/architecture.md)
- [构建与打包](/cn/development/build.md)
- [测试体系](/cn/development/testing.md)
