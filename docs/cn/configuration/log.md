#### 日志配置（global.log）

`global.log` 用于控制日志输出行为。

> 不配置 `global.log` 时不输出运行日志；配置加载或启动失败仍会在终端报告错误。配置日志时，`level` 为必填字段。

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `level` | `string` | 是 | 日志级别：`debug` / `info` / `warn` / `error`（也兼容 `err`） |
| `output` | `string` | 否 | 输出目标。省略或为 `console` 表示输出到终端；其他值按文件路径处理。 |
| `rotate` | `object` | 否 | 日志轮转参数。仅在文件输出时生效（控制台输出时忽略）。 |


`output` 为文件路径时，可以指定 `rotate` 子字段：

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `max_size` | `integer` | 否 | 单文件最大大小（MB），`> 0` |
| `daily` | `boolean` | 否 | 是否按本地时区按天轮转 |
| `max_files` | `integer` | 否 | 保留历史归档数量，默认 `7`，必须 `>= 1` |

历史日志会压缩为 gzip 归档，并按时间保留最近的 `max_files` 份。

> `rotate` 对象一旦配置，必须至少设置一个触发条件：`daily = true` 或 `max_size`。

---

#### 最小配置（控制台输出）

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

#### 完整配置（文件输出 + 轮转）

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

#### 日志级别说明

| 级别 | 输出内容 | 适用场景 |
|---|---|---|
| `debug` | 全部日志（含请求详情、规则匹配过程） | 排障调试 |
| `info` | 启动信息、配置摘要、资源更新、上游/监听器关键状态 | **生产环境推荐** |
| `warn` | 可恢复的异常（超时、重试） | 生产环境 |
| `error` | 严重错误（启动失败、资源加载失败） | 生产环境 |

日志级别按“阈值”生效，详细程度从高到低依次为：`debug` > `info` > `warn` > `error`。

- `debug` 会输出最完整的调试信息。
- `info` 会输出 `info` / `warn` / `error`。
- `warn` 只输出 `warn` / `error`。
- `error` 只输出错误日志。

带 `request id` 的日志可以把同一次 DNS 请求在 listener、规则、缓存、upstream 等链路中的日志串起来，便于排查问题。

对于带 `request id` 的日志，日志中还会自动附带该请求从首次出现开始计算的耗时，格式类似 `+12.345 ms`，方便快速判断请求处理时间。

该耗时表示日志追踪跨度，空闲超过 60 秒或追踪记录被清理后会重新计时；统计查询延迟请使用 metrics。

#### 注意事项

- 生产环境建议至少使用 `info`，排障阶段可临时调为 `debug`。
- 文件输出请确保进程对目标目录有写权限。
- 轮转失败会输出诊断信息；压缩失败时保留未压缩归档。若磁盘空间或权限异常，归档数可能暂时超过 `max_files`。
- `.gz.tmp` 是未完成的压缩文件，不属于有效归档；停机后可清理遗留临时文件。
- 轮转后无法重新打开日志文件时，日志转到控制台，`wizdns_logger_sink_write_error_total` 增加。修复目录权限或磁盘问题后，重启 WizDNS 恢复文件输出。
- `output` 写文件路径时，默认以追加方式写入现有文件。
- `rotate` 一旦配置，必须至少设置一个触发条件（`daily = true` 或 `max_size > 0`）。

Linux/macOS 的系统时区在首次使用时读取；修改系统时区或更新时区数据库后，请重启 WizDNS，使日志时间和按天轮转使用新数据。
