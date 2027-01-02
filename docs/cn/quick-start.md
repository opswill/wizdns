# 快速开始

本指南带你运行一个仅限本机访问的 UDP DNS 代理（监听 `127.0.0.1:5353`），无需管理员权限即可启动和验证。

## 1. 下载并解压

从 [GitHub Releases](https://github.com/opswill/wizdns/releases) 下载匹配操作系统与 CPU 架构的归档。以 Linux x86_64（musl 静态版）为例：

```sh
curl -fLO https://github.com/opswill/wizdns/releases/latest/download/wizdns-linux-x86_64-musl.tar.gz
tar -xzf wizdns-linux-x86_64-musl.tar.gz
cd linux-x86_64-musl
```

其他平台的包名见[安装与部署](/cn/install.md)。归档解压后会生成一个平台目录，Windows 可执行文件名为 `wizdns.exe`。

## 2. 保存配置

下方是一份**完整最小配置**。在解压目录中将其保存为 `config.json`（覆盖归档自带的默认配置）。示例上游为 `1.1.1.1:53`，可替换为当前网络可达的 DNS 服务器。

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

> `"$schema"` 仅用于编辑器补全与校验，WizDNS 启动时会自动忽略。在本地仓库中编辑时可改为 `"./config.schema.json"`。

## 3. 启动

**Linux / macOS / FreeBSD：**

```sh
./wizdns -c config.json
```

**Windows PowerShell：**

```powershell
.\wizdns.exe -c .\config.json
```

保持该终端运行，按 `Ctrl+C` 停止。若启动失败，先根据终端报错检查配置、监听或上游设置。

### 常用命令行参数

| 参数 | 说明 |
| --- | --- |
| `-c, --config <path>` | 指定配置文件路径（默认当前目录的 `config.json`） |
| `-h, --help` | 显示帮助信息并退出 |
| `--version` | 显示 WizDNS 版本及构建所用的 Zig 版本 |

## 4. 验证查询

在另一个终端中执行以下任一命令（仅指向本地代理，不修改系统 DNS）：

**dig（Linux / macOS / FreeBSD）：**

```sh
dig @127.0.0.1 -p 5353 example.com A
```

**nslookup（Windows PowerShell）：**

```powershell
nslookup -type=A -port=5353 example.com 127.0.0.1
```

- `dig`：确认 `SERVER` 为 `127.0.0.1#5353`、状态为 `NOERROR`，且 `ANSWER SECTION` 返回 A 记录。
- `nslookup`：确认域名下方返回了 IPv4 地址。

## 常见问题排查

| 现象 | 排查建议 |
| --- | --- |
| 启动报端口占用 | `5353` 可能被 mDNS 占用。将监听端口与查询命令同步改为 `1053`，上游端口仍保持 `53`。 |
| 进程运行但无输出 | 最小配置未启用日志。在顶层加入 `"global": {"log": {"level": "debug"}}`，重启后即可查看请求日志。 |
| 查询超时或 `SERVFAIL` | 在同机执行 `dig @1.1.1.1 example.com A` 测试直连；若同样失败，请更换本地可达的上游 DNS。 |
| 测试成功但其他应用未走代理 | 本例仅验证本机 UDP `5353`。系统 DNS 默认使用 `53` 端口，切换前请按[安装与部署](/cn/install.md)配置并验证 UDP 和 TCP。 |

## 下一步

- **服务局域网设备**：见[监听器配置](/cn/configuration/listeners.md)；监听非本机地址时请同步配置防火墙或 `source_addr` 访问控制。
- **加密上游与高可用**：见[上游配置](/cn/configuration/upstreams.md)，了解 DoT、DoH、DoQ 及多上游策略。
- **分流、拦截与本地回复**：见[场景示例](/cn/examples.md)，直接复用完整配置模板。
- **日志、缓存与指标**：见[全局配置](/cn/configuration/global.md)。
