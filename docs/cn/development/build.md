# 构建与测试

在仓库根目录执行这些命令。准备环境与安装位置见[安装说明](/cn/install.md)。构建只处理一个目标；不指定 `-Dtarget` 时使用本机 OS、CPU 和 ABI。是否交叉编译按目标与宿主的 OS、CPU 架构和 ABI 判断；显式指定与宿主相同的目标仍是本机构建。目标测试可在兼容运行环境下执行（包括 Linux 宿主直接运行 musl 目标，以及 Windows 宿主直接运行 gnu 目标）。

从其他目录调用时，可用 Zig 标准 `--build-file` 指向仓库的 `build.zig`。测试发现、suite 运行和依赖准备均以该仓库根目录为基准，不要求调用方先切换目录。

## 本机构建

首次准备依赖并构建（仓库根目录的 `deps.lock` 已锁定所有第三方依赖精确 commit）：

```sh
zig build deps-fetch
zig build deps
zig build
```

默认优化模式为 Debug。需要优化产物、并打包给同架构的其他机器时：

```sh
zig build package --release=fast -Dcpu=baseline
```

二进制与配置统一安装到 `zig-out/bin/`；归档和独立 SHA256 文件位于 `releases/`。`--prefix /path/to/output` 同时改变安装目录、测试使用的二进制位置及打包输入，归档仍写入 `releases/`。

打包会归一化归档内文件权限（可执行文件 `0755`、配置文件 `0644`），先准备完整归档与校验文件再原子替换已有产物；同名归档的并发打包经系统临时目录中的跨进程锁串行发布，不在 `releases/` 留下隐藏文件。

CPU 默认采用 Zig 的选择：本机构建使用本机 CPU，显式交叉目标使用目标架构默认值。`-Dcpu=baseline` 适合分发；`-Dcpu=haswell` 等具体型号需要与运行机器相符。

## 测试当前平台

| 命令 | 用途 | 公网 |
| --- | --- | --- |
| `zig build test-build-system` | 执行宿主 Debug 构建系统回归：依赖、SDK、清理、归档和工具 | 不需要 |
| `zig build test` | 模块功能及源码检查，需要第三方依赖 | 不需要 |
| `zig build test-integration` | 构建并启动 WizDNS，验证 CLI、连接、背压、规则和资源等本地集成行为 | 不需要 |
| `zig build bench` | 自动编译并运行 DNS 代理场景、入站、上游和模块短测（需要 Python 3）。输出 JSONL 和 CSV 到 `.zig-cache`。用 `zig build bench -- proxy` 对比拦截、缓存与转发，其他场景有 `core`、`listener`、`upstream`、`cache`、`rules`。`all` 运行全部常规场景，`pressure` 单独测过载与恢复。参数见 `zig build bench -- --help` | 不需要 |
| `zig build test-events` | 事件与连接生命周期测试，无需第三方协议库 | 不需要 |
| `zig build test-network` | 真实公网服务兼容性检查 | 需要 |
| `zig build test-all` | 当前配置下全部 5 个测试 suite（含 `test-network`） | 需要 |

选择入口时：修改构建工具使用 `test-build-system`；修改模块逻辑使用 `test`；涉及真实程序行为再加 `test-integration`；需要验证公网服务兼容性使用 `test-network`；完整全量验收使用 `test-all`（包含公网测试，无网环境请直接组合运行离线入口）。`test-all` 无条件聚合全部 5 个 suite（`test-build-system`、`test-events`、`test`、`test-integration`、`test-network`），不自动展开其他目标或优化模式，通常无需在 `test-all` 前后重复调用单独入口。`test-network` 检查每种上游协议是否有候选公网服务可用，不保证列出的每个服务全部可用。

模块测试采用所选优化模式；事件测试及本地进程/公网测试的运行器保留 Debug 检查，被测 WizDNS 二进制仍采用你选择的优化模式。例如验证将要部署的优化二进制，或按子串过滤用例：

```sh
zig build test-integration --release=fast -Dcpu=baseline
zig build test -Dtest-filter=test_packet_store
zig build test-all --summary all
```

PR/main CI 在三类原生 runner 上运行 Debug `zig build test-all`（`ubuntu-latest` 覆盖 `x86_64-linux-gnu` 与 `x86_64-linux-musl`，`windows-latest` 覆盖 `x86_64-windows-gnu`，`macos-latest` 覆盖 `aarch64-macos`），并在 `prepare` 阶段拉取一次锁定依赖源码供全矩阵复用。Release 流程独立于 CI，版本号统一取自 `build.zig.zon`（推送 `v*` 标签时强制校验与 `build.zig.zon` 一致），通过单一 `package` 矩阵构建打包全部 17 个目标（Linux x86_64/ARM64/RISC-V 64/ARMv7/x86 各含 GNU 与 musl、FreeBSD x86_64/ARM64、Windows x86_64/ARM64/x86、macOS x86_64/ARM64），在兼容 runner 上解压归档执行 `--version`/`--help` 冒烟验证，随后发布 GitHub Release 与 Docker 镜像（`linux/amd64`、`linux/arm64`）。第三方依赖编译在 CI 与手动测试中按 runner 实际逻辑 CPU 数设置 `WIZDNS_DEPS_JOBS`（上限为 4），在 Release 中固定为 4（macOS runner 为 3），本地未设置时默认 2。

测试每次调用都实际执行，编译可以复用缓存。runner 执行期间会隔离捕获每个用例的 `stderr`：通过或跳过仅打印单行 `<序号>/<总数> <测试名> ... ok (<耗时>)` / `SKIP (<原因>)`，单例与 suite 汇总耗时按需显示小时、分、秒、毫秒（如 `1h 2m 3s 4ms`、`26s 103ms`、`19ms`）；失败、panic 或超时时自动展示完整错误栈、泄漏信息、捕获的 `stderr`、保留临时目录与日志尾部，并在末尾集中汇总失败清单。`--summary all` 显示 Zig 构建步骤及编译缓存状态。每个 suite 默认时限为 600 秒，可用正整数 `-Dtest-timeout=900` 调整，这不会改变 DNS 请求超时。临时测试夹具在用例通过后自动删除，失败自动保留；设置 `WIZDNS_KEEP_TEST_TMP=1` 可在成功时也保留临时目录。

## 交叉编译

为所有目标相关命令指定相同 `-Dtarget`。例如 Linux ARM64 musl：

```sh
zig build deps-fetch
zig build deps -Dtarget=aarch64-linux-musl
zig build -Dtarget=aarch64-linux-musl --release=fast --prefix zig-out/arm64
zig build package -Dtarget=aarch64-linux-musl --release=fast --prefix zig-out/arm64
```

Windows ARM64：

```sh
zig build deps -Dtarget=aarch64-windows-gnu
zig build -Dtarget=aarch64-windows-gnu --release=fast --prefix zig-out/windows-arm64
```

先用 `deps-fetch` 同步锁定的第三方源码；`deps` 不下载第三方源码，交叉编译 macOS 所需的 SDK 会自动准备。为其他目标重复单目标命令即可，构建系统没有批量目标入口。不同目标并行时使用独立 `--prefix`，以免覆盖 `bin/`。

交叉编译通过只说明编译与链接成功。`test`、`test-events`、`test-integration` 等运行步骤需要能执行目标程序的宿主环境（例如 Linux GNU 宿主可直接运行 Linux musl 目标，Windows 宿主可直接运行 Windows gnu 目标）。源码与依赖的实际支持范围仍需在目标平台验证。

## macOS SDK

自动下载需要 `curl` 和支持 xz 的 `tar`。原生 macOS 需要 Xcode Command Line Tools。默认直接使用 Xcode 系统 SDK，不下载 SDK，也不使用残留的受管理 SDK。原生构建显式传入 `-Dsdk-dir` 也不改变这一选择；该选项在清理时仍决定受管理 SDK 的删除范围。和其他平台一样，第三方协议库仍通过 `deps-fetch` 和 `deps` 准备、构建；已安装 ABI 匹配的系统协议库时，可显式使用 `-Dlocal-deps=false`。

交叉编译到 macOS 时，包括 macOS 上跨 CPU 架构构建，`deps-fetch`、`deps`、`deps-fingerprint`、`deps-verify`、产品构建和目标测试编译会自动准备或复用匹配目标架构的受管理 SDK。例如构建 macOS ARM64：

```sh
zig build deps-fetch -Dtarget=aarch64-macos
zig build deps -Dtarget=aarch64-macos
zig build -Dtarget=aarch64-macos --release=fast --prefix zig-out/mac-arm64
```

Intel 目标使用 `x86_64-macos`。未指定 `-Dsdk-dir` 时，SDK 默认保存到 `deps/sdk/<arch>-macos/MacOSX.sdk`。显式 `-Dsdk-dir=/path/to/MacOSX.sdk` 直接指定可用于编译的最终 SDK 根目录，不会再追加架构或 `MacOSX.sdk`。`-Dsdk-manifest-url` 只指定下载元数据来源。`--help`、`format`、`doctor` 和清理命令不会下载 SDK。跨架构构建不能使用宿主架构的 Homebrew 库，应为目标构建本地依赖。

SDK 根目录必须包含 `usr/include`、`usr/lib`、`System/Library/Frameworks` 和 `SDKSettings.json`。有效目录直接复用；目录不存在时，自动下载、校验并解压到该最终目录；下载元数据**必须**提供所选 SDK 的 SHA256，缺失或校验失败会停止准备。已存在但无效的目录会报错，不会被覆盖。依赖、构建和测试应传入相同的 SDK 选项，例如：

```sh
zig build deps-fetch -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk
zig build deps -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk
zig build -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk
```

对于不由构建系统管理的外部 SDK，使用通用 `-Dsysroot` 覆盖上述选择；该路径不会被自动下载或清理。为依赖、构建和目标测试传入相同路径：

```sh
zig build deps -Dtarget=aarch64-macos -Dsysroot=/path/to/MacOSX.sdk
zig build -Dtarget=aarch64-macos -Dsysroot=/path/to/MacOSX.sdk --prefix zig-out/mac-arm64
```

macOS 不需要再传标准 `--sysroot`。非 macOS 平台下，`-Dsysroot` 仅传递给 CMake 依赖构建；若 Zig 编译器本身也需要自定义 sysroot，请额外传入标准 `--sysroot` 并保持一致。

## 参数参考

`zig build --help` 显示全部入口和选项。下列 11 个参数由 WizDNS 定义；没有列入表中的 `--prefix`、`--release` 等是 Zig 标准选项。

| 参数 | 默认值 | 用途与适用范围 |
| --- | --- | --- |
| `-Dversion=<string>` | `build.zig.zon` 中的 version | 二进制/metrics 的版本标识；不选择依赖版本，不决定优化模式 |
| `-Dlocal-deps=<bool>` | `true` | 使用 `deps/install/<triple>` 并校验；`false` 显式使用 ABI 和目标架构匹配的系统库 |
| `-Dstrip=<bool>` | Debug `false`，其他 `true` | 产品二进制去符号，不控制测试 runner |
| `-Dlto=<bool>` | 支持平台的非 Debug 产品启用 | 产品链接时优化，不控制测试 runner；Windows/macOS 显式 `true` 不支持 |
| `-Dsysroot=<path>` | 自动选择 SDK/平台默认 | 外部 SDK/sysroot 覆盖；不自动下载或清理 |
| `-Dsdk-dir=<path>` | `deps/sdk/<arch>-macos/MacOSX.sdk` | macOS 交叉目标受管理 SDK 的最终根目录，不追加子目录；有效则复用，不存在则准备，无效则失败 |
| `-Dsdk-manifest-url=<url>` | 内置 URL | macOS 交叉编译自动准备 SDK 时的元数据来源（必须含 SHA256） |
| `-Ddeps-lock=<path>` | `deps.lock` | 依赖锁文件路径；`deps-fetch`/`deps`/`deps-verify`/`deps-fingerprint` 读取该锁文件，`deps-resolve` 显式刷新锁文件 |
| `-Dfmt-check=<bool>` | `false` | `format` 仅检查而不修改文件 |
| `-Dtest-timeout=<seconds>` | `600` | 每个 suite 进程的 deadline，必须为正整数 |
| `-Dtest-filter=<string>` | 无 | 过滤要运行的测试用例名称子串，可重复指定 |

默认 SDK manifest URL 为 `https://raw.githubusercontent.com/joseluisq/macosx-sdks/refs/heads/master/macosx_sdks.json`，下载前强制按 manifest 提供的 SHA256 校验归档。

Zig 标准 helper 暴露的参数：

| 参数 | 用途 |
| --- | --- |
| `-Dtarget=<triple>` | 目标 OS、CPU 架构和 ABI，默认本机 |
| `-Dcpu=<model>` | CPU 型号/特性；需要分发通用产物时使用 `baseline` |
| `-Doptimize=debug\|safe\|fast\|small` | 优化模式，默认 `debug`；也可使用标准 `--release=fast/safe/small` |
| `-Dofmt=<format>` | 高级 object format 覆盖，通常由目标决定，无需设置 |
| `-Ddynamic-linker=<path>` | 高级动态解释器路径覆盖，不等同选择动态依赖库 |

链接方式由依赖来源和目标决定：默认直接链接已校验的本地第三方静态库；`-Dlocal-deps=false` 使用匹配目标的系统库，由链接器选择可用的库形式。Linux musl 的产品与目标测试（含独立事件测试）使用含 libc 的全静态链接；Linux GNU、macOS 和 Windows 沿用目标默认系统运行库链接方式。本地第三方库静态链接不意味着整个程序全静态。

需要全静态 Linux 产物时，显式选择 musl 目标，例如 `zig build -Dtarget=x86_64-linux-musl`。不提供 GNU/glibc 全静态覆盖开关。

系统依赖模式需要匹配目标架构、C/C++ ABI 的 BoringSSL、ngtcp2 crypto 库和其他依赖，不能用任意 OpenSSL 替代。系统模式也会链接 Zig 所用的 C++ runtime；静态库不能混用不兼容的 C++ ABI。第三方依赖固定按 CMake Release 配方构建，不继承产品的 optimize/cpu/LTO 参数。

受管理的 ngtcp2/nghttp3 统一禁用对象空闲池，并复用库内 KSL 私有索引，块随活跃条目收敛、空索引仅保留固定根块，避免每条连接保留已结束请求的对象和索引峰值。nghttp2 的 stream 索引使用平衡树，节点随活动项释放、空索引不保留 backing。nghttp2/nghttp3/ngtcp2 的调度队列也使用对象内二叉堆，不保留连接历史峰值指针数组；这会增加活跃对象的元数据。H3 优先级提示只更新已存在的请求流，不为未打开流保留对象。对象池策略增加分配调用，索引和队列操作也有 CPU 成本，不能据此认定吞吐提升或全部原生内存已线性收敛。构建在独立副本中准备这些私有存储，保持 `deps/src/` 不变；私有存储实现与配方均进入依赖指纹，更新后用 `zig build deps` 重建。`-Dlocal-deps=false` 的系统库只保证 ABI 匹配，其缓存与索引策略不由本项目控制。

## 排错与清理

```sh
zig build doctor
zig build deps-verify
zig build format -Dfmt-check=true
```

为交叉目标排错时附相同的 `-Dtarget` 和 SDK 选项。依赖提示缺失或过期时，用相同目标运行 `zig build deps`（构建先写入 staging 目录验证无误后再原子替换，失败不破坏旧安装）；只有源码缺失或与 `deps.lock` 不符时，才先运行 `zig build deps-fetch`。需要主动升级依赖锁文件时才执行 `zig build deps-resolve`。不要手工修改指纹。`WIZDNS_DEPS_JOBS` 可控制依赖编译并发，默认 2，未设置或为空沿用默认，覆盖值须为正整数。

| 命令 | 删除范围 |
| --- | --- |
| `zig build clean` | 固定的 `zig-out/` 和 `.zig-cache/`；保留依赖和归档，不跟随自定义 `--prefix` |
| `zig build clean-deps` | `deps/build/`、`deps/install/`、受管理 SDK 及 SDK 下载缓存；保留第三方源码、`deps.lock`、系统 SDK 和 `-Dsysroot` 外部 SDK |
| `zig build clean-all` | 上述范围、依赖源码（`deps/src/`）和 `releases/`；保留入库的 `deps.lock`、全局 Zig 缓存和自定义安装前缀 |

`clean-deps` 和 `clean-all` 显式传入 `-Dsdk-dir` 时，仅删除该最终 SDK 目录及 SDK 下载缓存，保留父目录和兄弟目录；未指定时清理整个 `deps/sdk/`，覆盖所有默认架构的 SDK。清理自定义 SDK 时，应传入构建时使用的相同 `-Dsdk-dir`。该目录由构建系统管理，包括复用的已有 SDK；需要保留的外部 SDK 应使用 `-Dsysroot`。仓库根目录及其父目录会被拒绝。

## 运行与并发机制

测试 runner 在正常结束、失败或超时时清理其拥有的进程组／Job。POSIX 下，本项目的嵌套 runner 会通过 owner 生命周期通知协作清理；任意第三方主动脱组仍不属于全树回收保证。

同架构 SDK 的并发准备共享跨进程锁；有效 SDK 仍可离线复用。不同下载缓存竞争同一个最终 SDK 目录时，采用原子、不覆盖的安装，并验证已有结果；无需为并行准备增加参数。
