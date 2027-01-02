# 日志配置（global.log）

`global.log` 控制 WizDNS 的运行日志级别、输出目标（终端或文件）与自动轮转策略。

> 省略 `global.log` 或设为 `null` 时关闭运行日志（配置加载与启动失败仍会输出到终端）。一旦配置了 `global.log`，`level` 为必填字段。

## 完整配置：快速开启调试日志并追踪查询

以下配置将 `debug` 日志输出到终端，便于排查单次 DNS 查询的完整链路：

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

启动 WizDNS 后发送一次测试查询：

```sh
dig @127.0.0.1 -p 5353 example.com A
```

在终端日志中按域名找到完成记录，再通过同一 `request id` 即可串联该查询在监听器、规则匹配、缓存与上游中的全部日志。

> 调试日志可能包含客户端 IP 与查询域名。分享前请先脱敏，排查结束后将 `level` 调回 `info`。

## 字段说明

### `global.log`

| 字段 | 类型 | 必填 | 默认值 | 说明 |
|---|---|---|---|---|
| `level` | `string` | 是 | — | 日志级别：`debug` / `info` / `warn` / `error` |
| `output` | `string` | 否 | `console` | 输出目标。省略、`null` 或 `"console"` 表示输出到终端；其他非空字符串按文件路径处理（不能为空字符串） |
| `rotate` | `object` | 否 | `null` | 日志轮转配置。仅在文件输出时生效，控制台输出时忽略 |

### `global.log.rotate`

当 `output` 为文件路径时可配置 `rotate`。历史日志默认压缩为 `.gz` 归档，按时间保留最近的 `max_files` 份。

| 字段 | 类型 | 必填 | 默认值 | 范围与说明 |
|---|---|---|---|---|
| `max_size` | `integer` | 否 | `null` | 单文件大小上限（MB），必须 `>= 1` |
| `daily` | `boolean` | 否 | `false` | 是否按本地时区按天轮转 |
| `max_files` | `integer` | 否 | `7` | 最多保留的历史压缩归档数，必须 `>= 1` |

> 配置 `rotate` 对象时，必须至少指定一个触发条件：`daily: true` 或 `max_size >= 1`。

## 日志级别

日志级别按阈值生效，详细程度由高到低为 `debug` > `info` > `warn` > `error`：

| 级别 | 输出内容 | 适用场景 |
|---|---|---|
| `debug` | 全部日志（含请求详情、规则匹配与链路追踪） | 排障调试 |
| `info` | 启动信息、配置摘要、资源更新、监听器与上游关键状态（含 `warn` / `error`） | **生产环境推荐** |
| `warn` | 可恢复异常，如超时与重试（含 `error`） | 生产环境 |
| `error` | 严重错误，如启动失败、资源加载失败 | 生产环境 |

## 常用配置示例

以下示例均监听本机 `127.0.0.1:5353`：

### 生产推荐：终端 `info` 日志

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

### 文件输出与自动轮转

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

## 细节与内部机制

- **请求追踪与耗时标记**：带有 `request id` 的日志可将同一次 DNS 请求在 listener、规则、缓存与 upstream 中的记录串联起来，并自动附带请求首次出现以来的耗时（例如 `+12.345 ms`）。该耗时仅表示日志追踪跨度，空闲超过 60 秒或追踪记录被清理后会重新计时；统计查询延迟请使用[监控指标](/cn/configuration/metrics.md)。
- **权限与追加模式**：文件输出默认以追加方式写入现有文件，请确保进程对目标目录有写权限。
- **轮转失败与降级**：轮转失败会输出诊断信息；压缩失败时保留未压缩归档；磁盘或权限异常时归档数可能暂时超过 `max_files`。若轮转后无法重新打开日志文件，输出会回退到控制台且 `wizdns_logger_sink_write_error_total` 递增；修复环境后重启 WizDNS 恢复文件输出。
- **临时文件**：`.gz.tmp` 表示未完成的压缩临时文件，不属于有效归档，停机后可手动清理。
- **时区解析**：默认系统时区在首次使用时解析（优先读取符合配置语法的 `TZ` 环境变量，回退到操作系统本地时区）。修改系统时区、`TZ` 或时区数据库后，需重启 WizDNS 使日志时间与按天轮转生效。

## 相关文档

- [全局配置（global）](/cn/configuration/global.md)
- [缓存配置（global.cache）](/cn/configuration/cache.md)
- [监控配置（global.metrics）](/cn/configuration/metrics.md)
