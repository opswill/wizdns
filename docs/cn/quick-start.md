# 快速开始

下面先运行一个仅供本机使用的 UDP DNS 代理，监听 `127.0.0.1:5353`，不需要绑定 53 端口的权限。

## 1. 下载并解压

从 [GitHub Releases](https://github.com/opswill/wizdns/releases) 选择匹配系统与 CPU 的归档。Linux x86_64 可使用 musl 包：

```sh
curl -fLO https://github.com/opswill/wizdns/releases/latest/download/wizdns-linux-x86_64-musl.tar.gz
tar -xzf wizdns-linux-x86_64-musl.tar.gz
cd linux-x86_64-musl
```

其他系统的包名见[安装](/cn/install.md)。每个归档包含一个平台目录，Windows 二进制名为 `wizdns.exe`。

## 2. 保存配置

在解压目录将下面内容保存为 `config.json`。它使用 `1.1.1.1:53` 作为直连上游，可替换为网络中可访问的 DNS 服务器。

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

> 顶层的 `"$schema"` 字段仅用于 VS Code 等编辑器的自动补全和实时校验，WizDNS 启动时会自动忽略。如果在仓库本地编辑，也可改为 `"./config.schema.json"`。

## 3. 启动

Linux/macOS：

```sh
./wizdns -c config.json
```

Windows PowerShell：

```powershell
.\wizdns.exe -c .\config.json
```

保持终端运行。按 Ctrl+C 停止；如果启动失败，先查看终端中的配置、监听或上游错误。

### 常用命令行参数

| 参数 | 说明 |
| --- | --- |
| `-c, --config <path>` | 指定配置文件路径（默认当前目录的 `config.json`） |
| `-h, --help` | 显示帮助信息 |
| `--version` | 显示 WizDNS 版本与构建所用的 Zig 版本 |

## 4. 验证查询

在另一个终端使用 DNS 查询工具：

```sh
dig @127.0.0.1 -p 5353 example.com A
```

确认收到响应后，再将系统或其他应用的 DNS 指向代理。普通系统 DNS 设置通常使用 53 端口，不能直接把本例的 5353 端口填进去；正式接管 DNS 前请按环境调整监听端口和权限。

## 接下来

- 为局域网提供服务：[监听器配置](/cn/configuration/listeners.md)。修改为非本机地址时同步设置访问控制。
- 使用加密上游或故障切换：[上游配置](/cn/configuration/upstreams.md)。
- 按域名分流、拦截或自定义回复：[场景示例](/cn/examples.md)。
- 查看日志、缓存和指标：[全局配置](/cn/configuration/global.md)。

查询无响应时，依次确认进程仍在运行、查询使用了正确端口、上游可达；不要先把复杂规则加入尚未验证的最小配置。
