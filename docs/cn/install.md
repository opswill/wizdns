# 安装与部署

选择预编译归档可直接运行；使用容器便于部署；需要指定工具链、CPU 或目标架构时可从源码构建。

## 选择发布包

在 [GitHub Releases](https://github.com/opswill/wizdns/releases) 选择与你的系统和 CPU 对应的归档：

| 平台 | 文件名 |
| --- | --- |
| Linux x86_64 GNU | `wizdns-linux-x86_64-gnu.tar.gz` |
| Linux x86_64 musl | `wizdns-linux-x86_64-musl.tar.gz` |
| Linux ARM64 GNU | `wizdns-linux-aarch64-gnu.tar.gz` |
| Linux ARM64 musl | `wizdns-linux-aarch64-musl.tar.gz` |
| Linux RISC-V 64 GNU | `wizdns-linux-riscv64-gnu.tar.gz` |
| Linux RISC-V 64 musl | `wizdns-linux-riscv64-musl.tar.gz` |
| Linux ARMv7 GNU (hard-float) | `wizdns-linux-arm-gnueabihf.tar.gz` |
| Linux ARMv7 musl (hard-float) | `wizdns-linux-arm-musleabihf.tar.gz` |
| Linux x86 (32-bit) GNU | `wizdns-linux-x86-gnu.tar.gz` |
| Linux x86 (32-bit) musl | `wizdns-linux-x86-musl.tar.gz` |
| FreeBSD x86_64 | `wizdns-freebsd-x86_64.tar.gz` |
| FreeBSD ARM64 | `wizdns-freebsd-aarch64.tar.gz` |
| Windows x86_64 | `wizdns-windows-x86_64.tar.gz` |
| Windows ARM64 | `wizdns-windows-aarch64.tar.gz` |
| Windows x86 (32-bit) | `wizdns-windows-x86.tar.gz` |
| macOS Intel | `wizdns-macos-x86_64.tar.gz` |
| macOS Apple Silicon | `wizdns-macos-aarch64.tar.gz` |

Linux musl 包采用全静态链接；GNU 包需要兼容的 glibc。macOS 和 Windows 请按 CPU 选择。该表说明发布包，不限制本地构建命令的目标选择。

下载后解压，进入归档中的平台目录。Linux x86_64 示例：

```sh
tar -xzf wizdns-linux-x86_64-musl.tar.gz
cd linux-x86_64-musl
./wizdns --version
```

正式部署前可下载同一 Release 的 `SHA256SUMS`，在归档所在目录校验相应条目。归档内的 `config.json` 是起始配置；首次本地体验可使用[快速开始](/cn/quick-start.md)中的 5353 端口配置。

在 Linux 上使用 systemd 托管运行时，将二进制安装到 `/usr/local/bin/wizdns`、配置放到 `/etc/wizdns/config.json`，并按需为日志或资源缓存目录授予运行用户写权限。监听小于 1024 的端口（如 53、443、853）时，可在 unit 中添加 `AmbientCapabilities=CAP_NET_BIND_SERVICE`（或对二进制授予 `cap_net_bind_service`）。

## Docker

镜像提供 `linux/amd64` 与 `linux/arm64`。将自己的配置保存为当前目录的 `config.json`：

```sh
docker run -d \
  --name wizdns \
  --restart unless-stopped \
  -e TZ=Asia/Shanghai \
  -p 53:53/udp \
  -v "$(pwd)/config.json:/etc/wizdns/config.json:ro" \
  ghcr.io/opswill/wizdns:latest
```

该命令只映射 UDP 53，容器内配置应监听 `0.0.0.0:53`；快速开始的本机 5353 配置需相应调整。配置其他协议和端口后，应增加对应映射。镜像已内置 `tzdata`，可通过 `-e TZ=Asia/Shanghai`（或 `UTC+08:00`、挂载 `/etc/localtime`）指定默认时区，供日志时间戳、按天轮转与省略 `timezone` 的 `time_range` 规则使用；规则中也可直接使用 IANA 时区名。`latest` 指向稳定版本，需要固定部署时改用具体版本标签。日志、资源缓存或其他需写文件的路径，应单独提供可写挂载目录。

## 从源码安装

准备 Zig 0.17.1、Git、CMake 和 Ninja。Windows x86/x86_64 依赖还需要 NASM；原生 macOS 需要 Xcode Command Line Tools。在仓库根目录执行：

```sh
zig build deps-fetch
zig build deps
zig build --release=fast -Dcpu=baseline
```

原生 macOS 默认使用 Xcode 系统 SDK，第三方协议库仍由上述命令构建；已安装匹配的系统协议库时可显式使用 `-Dlocal-deps=false`。交叉编译 macOS 时，带相同 `-Dtarget` 的依赖、构建和测试命令会自动准备所需 SDK；`-Dsdk-dir` 指定受管理 SDK 的最终根目录，不追加子目录；已有有效目录会复用，目录不存在则自动准备，已有无效目录报错。不由构建系统管理或清理的外部 SDK 使用 `-Dsysroot`。

产物与 `config.json` 安装到 `zig-out/bin/`。Linux/macOS 使用 `zig-out/bin/wizdns`，Windows 使用 `zig-out/bin/wizdns.exe`。

未指定优化模式时为 Debug，未指定目标时构建本机。`-Dcpu=baseline` 适合分发给同架构的其他机器。修改安装位置使用 `--prefix /path/to/output`。

已有依赖锁时，用 `zig build deps-fetch -Ddeps-lock=/path/to/resolved` 重现相同依赖。Release 附带的 `DEPENDENCIES` 文件也可作锁文件。工具链、SDK 和目标参数仍应匹配。

完整参数、交叉编译和 SDK 用法见[构建与打包](/cn/development/build.md)，测试方法见[测试体系](/cn/development/testing.md)。配置监听、上游和规则见[配置参考](/cn/configuration/overview.md)。

## 更新与排错

替换二进制前保留自己的配置和资源文件；新归档中的示例配置不应直接覆盖正在使用的配置。更换版本后先检查启动输出，再验证一次查询。

- 无法绑定端口：检查端口占用、监听地址和权限。
- 配置加载失败：按终端中的字段位置修正 JSON 或配置值。
- 上游无响应：先用最小配置验证上游连通性，再加入代理和规则。
- 源码构建提示依赖缺失或过期：执行相同目标的 `zig build deps`，不要修改指纹文件；详见[构建排错](/cn/development/build.md)。
