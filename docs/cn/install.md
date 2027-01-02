# 安装与部署

WizDNS 提供预编译发布包、多架构 Docker 镜像与源码构建三种安装方式。按运行环境选择最短路径：

```mermaid
flowchart TD
    Start["选择安装方式"] --> Container{"使用容器部署?"}
    Container -->|是| Docker["拉取 Docker 镜像 (amd64 / arm64)"]
    Container -->|否| Custom{"需要自定义工具链或目标架构?"}
    Custom -->|否| Release["下载 GitHub Releases 预编译包"]
    Custom -->|是| Source["从源码构建 (Zig 0.17.1)"]
```

## 预编译发布包

从 [GitHub Releases](https://github.com/opswill/wizdns/releases) 下载对应平台的归档与 `SHA256SUMS`，校验后解压运行（以 Linux x86_64 musl 静态版为例）：

```sh
curl -fLO https://github.com/opswill/wizdns/releases/latest/download/wizdns-linux-x86_64-musl.tar.gz
curl -fLO https://github.com/opswill/wizdns/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf wizdns-linux-x86_64-musl.tar.gz
cd linux-x86_64-musl
./wizdns --version
```

> 归档内置的 `config.json` 默认监听 UDP `0.0.0.0:53`、转发至 `223.5.5.5:53` 并开启 `debug` 日志。首次本机体验建议使用[快速开始](/cn/quick-start.md)中的 `127.0.0.1:5353` 配置。

### 官方发布目标（17 个）

| 系统 | 架构 / 运行库 | 归档文件名 |
| --- | --- | --- |
| Linux | x86_64 GNU | `wizdns-linux-x86_64-gnu.tar.gz` |
| Linux | x86_64 musl（静态） | `wizdns-linux-x86_64-musl.tar.gz` |
| Linux | ARM64 GNU | `wizdns-linux-aarch64-gnu.tar.gz` |
| Linux | ARM64 musl（静态） | `wizdns-linux-aarch64-musl.tar.gz` |
| Linux | RISC-V 64 GNU | `wizdns-linux-riscv64-gnu.tar.gz` |
| Linux | RISC-V 64 musl（静态） | `wizdns-linux-riscv64-musl.tar.gz` |
| Linux | ARMv7 GNU (hard-float) | `wizdns-linux-arm-gnueabihf.tar.gz` |
| Linux | ARMv7 musl (hard-float, 静态) | `wizdns-linux-arm-musleabihf.tar.gz` |
| Linux | x86 (32-bit) GNU | `wizdns-linux-x86-gnu.tar.gz` |
| Linux | x86 (32-bit) musl（静态） | `wizdns-linux-x86-musl.tar.gz` |
| FreeBSD | x86_64 | `wizdns-freebsd-x86_64.tar.gz` |
| FreeBSD | ARM64 | `wizdns-freebsd-aarch64.tar.gz` |
| Windows | x86_64 | `wizdns-windows-x86_64.tar.gz` |
| Windows | ARM64 | `wizdns-windows-aarch64.tar.gz` |
| Windows | x86 (32-bit) | `wizdns-windows-x86.tar.gz` |
| macOS | Intel (x86_64) | `wizdns-macos-x86_64.tar.gz` |
| macOS | Apple Silicon (ARM64) | `wizdns-macos-aarch64.tar.gz` |

> Linux musl 包为全静态链接，不依赖宿主机 glibc；GNU 包需要兼容版本的 glibc。此表仅列出官方发布包，不限制本地源码构建的目标架构。

## Docker 部署

官方镜像发布在 `ghcr.io/opswill/wizdns`（Alpine Linux，支持 `linux/amd64` 与 `linux/arm64`，提供 `vX.Y.Z`、`X.Y.Z`、`latest` 标签）。

### 快速试运行（内置配置）

镜像内置 `/etc/wizdns/config.json`（容器内监听 UDP `0.0.0.0:53`，上游 `223.5.5.5:53`，开启 `debug` 日志）。确认宿主机 UDP `5353` 空闲后运行：

```sh
docker run -d --name wizdns -p 127.0.0.1:5353:53/udp ghcr.io/opswill/wizdns:latest
docker logs wizdns
dig @127.0.0.1 -p 5353 example.com A
```

### 挂载自定义配置

自定义 `config.json` 需将容器内监听地址设为 `0.0.0.0:53`（容器内的 `127.0.0.1` 仅容器自身可达）。下例映射到宿主机 UDP `1053`：

```sh
docker run -d --name wizdns-custom --restart unless-stopped \
  -p 127.0.0.1:1053:53/udp \
  -v "$(pwd)/config.json:/etc/wizdns/config.json:ro" \
  ghcr.io/opswill/wizdns:latest
dig @127.0.0.1 -p 1053 example.com A
```

> **容器部署要点**
> - **按协议映射端口**：启用 TCP `53` 时，在镜像名前追加 `-p 127.0.0.1:1053:53/tcp`；对局域网开放时将发布地址改为宿主机局域网 IP。
> - **权限分离**：日志与资源缓存目录单独挂载为可写，证书与私钥按只读（`:ro`）挂载，配置内填写容器路径。
> - **时区与版本固定**：镜像内置 `tzdata`，可通过 `-e TZ=Asia/Shanghai` 指定日志、按日轮转及未显式指定时区的 `time_range` 规则时区；生产环境建议固定版本标签（如 `v1.2.0`）。

## 为局域网提供服务

将以下配置保存为 `config.json`，在局域网 IP `192.168.1.10` 的 UDP 与 TCP `53` 端口同时提供服务，并将查询转发至 `1.1.1.1:53`：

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

- 将 `192.168.1.10` 替换为服务器实际的局域网 IP。
- 通过防火墙仅允许可信网段访问 UDP/TCP `53` 端口；同时开启 TCP 确保 UDP 响应截断时客户端正常回退。
- 切勿将上游指回 WizDNS 自身或会转发回 WizDNS 的路由器，避免解析环路。

重启后，在另一台局域网设备上分别验证 UDP 与 TCP，均返回 A 记录后再调整客户端 DNS 或路由器 DHCP：

```sh
dig @192.168.1.10 example.com A
dig @192.168.1.10 example.com A +tcp
```

## Linux systemd 服务

创建专用系统用户 `wizdns`，将可执行文件放到 `/usr/local/bin/wizdns`，配置保存为 `/etc/wizdns/config.json`。赋予 `wizdns` 对配置、证书和私钥的读权限，以及对日志与资源缓存目录的写权限。

保存以下单元文件至 `/etc/systemd/system/wizdns.service`（仅监听 1024 以上端口时可省略 `AmbientCapabilities`）：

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

启用并检查服务状态与日志：

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now wizdns
sudo systemctl status wizdns
sudo journalctl -u wizdns -n 50
```

修改配置后执行 `sudo systemctl restart wizdns` 并重新验证查询。配置中的相对路径基于 `WorkingDirectory`（`/etc/wizdns`）解析。

## 从源码构建

前置工具：Zig `0.17.1`、Git、CMake 与 Ninja（Windows x86/x86_64 依赖还需 NASM；原生 macOS 需 Xcode Command Line Tools）。在仓库根目录执行：

```sh
zig build deps-fetch
zig build deps
zig build --release=fast -Dcpu=baseline
```

二进制与示例配置输出至 `zig-out/bin/`。交叉编译、受管理 SDK 与依赖锁说明见[构建与打包](/cn/development/build.md)。

## 更新与排错

> 升级替换二进制前请备份现有配置与资源文件，避免用新归档自带的 `config.json` 覆盖线上配置。升级后先确认启动日志无报错，再执行一次查询验证。

| 现象 | 排查步骤 |
| --- | --- |
| 无法绑定端口 | 检查端口是否被占用、监听地址是否存在于本机，以及绑定低端口（<1024）所需权限 |
| 配置加载失败 | 按终端报错中的字段名或行列号修正 JSON 语法与字段值 |
| 上游无响应 | 先用最小配置验证上游直连连通性，确认正常后再逐步加入代理与规则 |
| 源码构建提示依赖缺失或过期 | 为同一目标重新执行 `zig build deps`，切勿手改指纹文件；详见[构建与打包](/cn/development/build.md) |
