# 构建与打包

WizDNS 采用基于 Zig（最低版本见 `build.zig.zon`，当前 `0.17.1`）的单目标构建系统：每次调用处理单个目标（默认本机），通过 `deps.lock` 锁定全部 5 个受管理第三方库（BoringSSL、PCRE2、nghttp2、ngtcp2、nghttp3）的精确 commit。

```mermaid
flowchart TD
  lock["deps.lock (锁定依赖 commit)"] --> fetch["zig build deps-fetch"]
  fetch --> src["deps/src/ (同步源码)"]
  fetch --> sdk["受管理 macOS SDK (仅交叉编译 macOS)"]
  src --> deps["zig build deps"]
  sdk --> deps
  deps --> install["deps/install/{triple} (staging 原子安装 + SHA-256 指纹)"]
  install --> build["zig build (编译并安装至 prefix/bin)"]
  build --> pkg["zig build package (生成 releases/ 归档与 SHA256)"]
```

## 快速本机构建与验证

**前置工具**：Zig `0.17.1`、Git、CMake 与 Ninja（Windows x86/x86_64 依赖还需 NASM；原生 macOS 需 Xcode Command Line Tools）。

在仓库根目录首次准备依赖、构建并运行离线测试（默认 Debug 模式）：

```sh
zig build deps-fetch
zig build deps
zig build
zig build test
```

构建优化产物并打包分发给同架构的其他机器：

```sh
zig build package --release=fast -Dcpu=baseline
```

- **产物路径**：二进制与默认 `config.json` 输出到 `zig-out/bin/`；归档（`wizdns-<target>.tar.gz`）和 `.sha256` 校验文件写入 `releases/`。`--prefix /path/to/output` 会同时改变安装目录、测试使用的二进制位置与打包输入（归档仍写入 `releases/`）。
- **其他目录调用**：可使用 Zig 标准 `--build-file` 指向仓库 `build.zig`，无需先切换工作目录。

## 常用 `zig build` 入口速查

`zig build --help` 显示全部入口与参数。主要公开入口如下：

| 入口 | 用途 | 需要公网 |
| --- | --- | --- |
| `zig build`（即 `build`） | 编译并安装所选目标二进制与 `config.json` 到 `<prefix>/bin` | 否 |
| `zig build deps-fetch` | 按 `deps.lock` 同步 `deps/src/`；交叉编译 macOS 时自动准备受管理 SDK | 是（首次或更新） |
| `zig build deps` | 从 `deps/src/` 编译所选目标静态库并经 staging 原子安装至 `deps/install/<triple>` | 否（交叉 macOS 首次准备 SDK 除外） |
| `zig build deps-verify` | 校验所选目标静态库与 SHA-256 指纹（不触发编译） | 否 |
| `zig build deps-fingerprint` | 打印所选目标的 SHA-256 依赖指纹（不触发编译） | 否 |
| `zig build deps-resolve` | 解析最新稳定上游 commit 并原子更新 `deps.lock`（仅主动升级依赖时运行） | 是 |
| `zig build package` | 构建所选目标并生成 `releases/wizdns-<target>.tar.gz` 与 `.sha256` | 否 |
| `zig build format` | 格式化 `src`、`tests`、`build.zig`、`build.zig.zon`、`build_support`（`-Dfmt-check=true` 仅检查） | 否 |
| `zig build doctor` | 输出所选目标、链接方式、工具可用性与依赖元数据（不构建依赖） | 否 |
| `zig build test-build-system` | 宿主 Debug 构建系统离线回归（依赖、SDK、清理、归档） | 否 |
| `zig build test-events` | 无第三方协议库的事件后端与 owner 生命周期测试（Debug） | 否 |
| `zig build test` | 模块功能测试与源码架构边界检查（需要第三方依赖） | 否 |
| `zig build test-integration` | 本地真实二进制集成测试（CLI、连接、背压、规则与资源） | 否 |
| `zig build test-network` | 公网协议兼容性 canary（每种上游协议至少一个候选可用） | 是 |
| `zig build test-all` | 无条件聚合当前配置下全部 5 个测试套件（含 `test-network`） | 是 |
| `zig build bench` | 本地基准测试（需 Python 3；详见[基准测试与内存工具](/cn/development/benchmark.md)） | 否 |
| `zig build probe-listener` | 供 `tests/tools/listener_memory_ledger.py` 使用的插桩测试入口 | 否 |
| `zig build clean` / `clean-deps` / `clean-all` | 清理构建输出、依赖安装或全量本地缓存（详见「排错与清理」） | 否 |

> 目标测试可在兼容运行环境下执行（如 Linux 宿主直接运行 musl 目标，Windows 宿主直接运行 gnu 目标）。完整测试说明见[测试体系](/cn/development/testing.md)。

## 构建选项参考

### WizDNS 自定义选项（11 项）

| 参数 | 默认值 | 用途与适用范围 |
| --- | --- | --- |
| `-Dversion=<string>` | `build.zig.zon` 中的 version | 二进制/metrics 的版本标识；不选择依赖版本，不决定优化模式 |
| `-Dlocal-deps=<bool>` | `true` | 使用并校验 `deps/install/<triple>`；`false` 显式使用 ABI 和架构匹配的系统库 |
| `-Dstrip=<bool>` | Debug `false`，其他 `true` | 产品二进制去符号，不控制测试 runner |
| `-Dlto=<bool>` | 支持平台的非 Debug 产品启用 | 产品链接时优化，不控制测试 runner；Windows/macOS 显式 `true` 不支持 |
| `-Dsysroot=<path>` | 自动选择 SDK/平台默认 | 外部 SDK/sysroot 覆盖；不自动下载或清理 |
| `-Dsdk-dir=<path>` | `deps/sdk/<arch>-macos/MacOSX.sdk` | macOS 交叉目标受管理 SDK 最终根目录（不追加子目录） |
| `-Dsdk-manifest-url=<url>` | 内置 manifest URL | macOS 交叉编译自动准备 SDK 的元数据来源（必须含 SHA256） |
| `-Ddeps-lock=<path>` | `deps.lock` | 依赖锁文件路径，供 `deps-*` 命令读取或由 `deps-resolve` 刷新 |
| `-Dfmt-check=<bool>` | `false` | `format` 仅检查而不修改文件 |
| `-Dtest-timeout=<seconds>` | `600` | 每个测试 suite 进程的 deadline（正整数，不影响 DNS 超时） |
| `-Dtest-filter=<string>` | 无 | 过滤测试用例名称子串，可重复指定 |

默认 SDK manifest URL 为 `https://raw.githubusercontent.com/joseluisq/macosx-sdks/refs/heads/master/macosx_sdks.json`。

### Zig 标准选项

| 参数 | 用途 |
| --- | --- |
| `-Dtarget=<triple>` | 目标 OS、CPU 架构和 ABI，默认本机 |
| `-Dcpu=<model>` | CPU 型号/特性；分发通用产物使用 `baseline` |
| `-Doptimize=debug\|safe\|fast\|small` | 优化模式，默认 `debug`；也可使用 `--release=fast/safe/small` |
| `-Dofmt=<format>` | 高级 object format 覆盖，通常由目标决定 |
| `-Ddynamic-linker=<path>` | 高级动态解释器路径覆盖，不等同选择动态依赖库 |

## 交叉编译

是否交叉编译按目标与宿主的 OS、CPU 架构和 ABI 判断（显式指定与宿主相同的目标仍是本机构建）。为所有目标相关命令传入相同的 `-Dtarget`，并行构建不同目标时使用独立 `--prefix` 以免覆盖 `bin/`。

Linux ARM64 musl（全静态链接）：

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

> 交叉编译通过只说明编译与链接成功，不等于目标平台原生验收。`deps` 不下载第三方源码（需先运行 `deps-fetch`），但交叉编译 macOS 时会自动准备受管理 SDK。构建系统不提供批量目标入口，多目标需逐个调用。

## macOS SDK 管理

自动下载需要 `curl` 和支持 xz 的 `tar`。

- **原生 macOS**：需要 Xcode Command Line Tools，默认直接使用 Xcode 系统 SDK，不下载 SDK，也不使用残留的受管理 SDK。原生构建显式传入 `-Dsdk-dir` 不会改变这一选择（该选项在清理时仍控制受管理 SDK 的删除范围）。第三方库仍通过 `deps-fetch` / `deps` 准备，已安装 ABI 匹配系统库时可显式传入 `-Dlocal-deps=false`。
- **交叉编译 macOS（含 macOS 上跨 CPU 架构）**：`deps-fetch`、`deps`、`deps-fingerprint`、`deps-verify`、产品构建和目标测试编译会自动准备或复用匹配目标架构的受管理 SDK（默认路径 `deps/sdk/<arch>-macos/MacOSX.sdk`）。`--help`、`format`、`doctor` 和清理命令不会下载 SDK。跨架构构建不能使用宿主架构的 Homebrew 库。

```sh
zig build deps-fetch -Dtarget=aarch64-macos
zig build deps -Dtarget=aarch64-macos
zig build -Dtarget=aarch64-macos --release=fast --prefix zig-out/mac-arm64
```

Intel 目标使用 `x86_64-macos`。

### 自定义受管理 SDK 与外部 `-Dsysroot`

- **受管理路径（`-Dsdk-dir`）**：直接指定可用于编译的最终 SDK 根目录，不会再追加架构或 `MacOSX.sdk`。根目录须包含 `usr/include`、`usr/lib`、`System/Library/Frameworks` 和 `SDKSettings.json`：有效目录直接复用，不存在时自动下载并校验 SHA256（缺失或校验失败会中止），已存在但无效则报错且不覆盖。
- **外部 SDK（`-Dsysroot`）**：覆盖自动选择，不会被自动下载或清理。macOS 无需额外传标准 `--sysroot`；非 macOS 平台下 `-Dsysroot` 仅传递给 CMake 依赖构建，若 Zig 编译器本身也需要自定义 sysroot，需额外传入一致的标准 `--sysroot`。

```sh
# 方式一：受管理自定义 SDK 目录
zig build deps-fetch -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk
zig build deps -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk
zig build -Dtarget=aarch64-macos -Dsdk-dir=/path/to/MacOSX.sdk

# 方式二：不受构建系统管理的外部 SDK
zig build deps -Dtarget=aarch64-macos -Dsysroot=/path/to/MacOSX.sdk
zig build -Dtarget=aarch64-macos -Dsysroot=/path/to/MacOSX.sdk --prefix zig-out/mac-arm64
```

同架构 SDK 的并发准备共享跨进程锁，有效 SDK 可离线复用；不同下载缓存竞争同一最终目录时采用原子、不覆盖安装并校验结果。

## 链接、依赖补丁与打包机制

- **链接模式**：默认直接链接本地已校验静态库；`-Dlocal-deps=false` 使用匹配目标架构和 C/C++ ABI 的系统库（不能用任意 OpenSSL 替代 BoringSSL，静态库不可混用不兼容的 C++ ABI）。Linux musl 的产品与目标测试（含 `test-events`）全静态链接 libc；Linux GNU、macOS 和 Windows 沿用系统运行库默认链接（不提供 GNU/glibc 全静态开关）。第三方依赖固定按 CMake Release 配方构建，不继承产品的 optimize/cpu/LTO 参数。
- **受管理协议库存储补丁**：构建在独立构建副本中准备补丁（不改 `deps/src/`），并计入 SHA-256 指纹：
  - `ngtcp2` / `nghttp3` 禁用对象空闲池并复用 KSL 私有索引，空索引仅保留固定根块；H3 优先级提示仅更新已存在请求流。
  - `nghttp2` 的 stream 索引使用平衡树，空索引不保留 backing。
  - `nghttp2` / `nghttp3` / `ngtcp2` 调度队列均使用对象内二叉堆，不保留历史峰值指针数组。
  - Windows MinGW 的 BoringSSL 附带 `SRWLOCK` 线程补丁。
  - `-Dlocal-deps=false` 系统库模式的缓存与索引策略不由本项目控制。
- **CPU 选择与原子打包**：CPU 默认采用 Zig 选择（本机构建用本机 CPU，显式交叉目标用架构默认值）；分发通用产物使用 `-Dcpu=baseline`，指定具体型号（如 `-Dcpu=haswell`）须与运行机器匹配。打包会归一化归档内权限（可执行文件 `0755`、配置文件 `0644`），先完整生成归档与校验文件再原子替换已有产物；同名归档的并发打包经系统临时目录中的跨进程锁串行发布，不在 `releases/` 留下隐藏文件。
- **依赖编译并发**：`WIZDNS_DEPS_JOBS` 控制依赖编译并发数（本地默认 `2`，须为正整数；CI/手动测试按逻辑 CPU 数设上限 `4`，Release 固定为 `4`，macOS runner 为 `3`）。

## 排错与清理

常用诊断命令（交叉目标时传入相同的 `-Dtarget` 和 SDK 选项）：

```sh
zig build doctor
zig build deps-verify
zig build deps-fingerprint
zig build format -Dfmt-check=true
```

依赖缺失或过期时运行 `zig build deps`（先写入 staging 目录校验再原子替换，失败不破坏旧安装）；仅在源码缺失或与 `deps.lock` 不符时先运行 `zig build deps-fetch`。**禁止手工修改指纹。**

| 命令 | 删除范围 |
| --- | --- |
| `zig build clean` | 固定的 `zig-out/` 和 `.zig-cache/`；保留依赖与归档，不跟随自定义 `--prefix` |
| `zig build clean-deps` | `deps/build/`、`deps/install/`、受管理 SDK 及 SDK 下载缓存；保留 `deps/src/`、`deps.lock`、系统 SDK 和 `-Dsysroot` 外部 SDK |
| `zig build clean-all` | 上述全部范围、`deps/src/` 和 `releases/`；保留入库的 `deps.lock`、全局 Zig 缓存和自定义安装前缀 |

> `clean-deps` 与 `clean-all` 显式传入 `-Dsdk-dir` 时，仅删除该最终 SDK 目录及下载缓存（保留父/兄弟目录）；未指定时清理整个 `deps/sdk/`。仓库根目录及其父目录会被安全拒绝。需要长期保留的外部 SDK 请使用 `-Dsysroot`。

---

相关文档：

- [安装与部署](/cn/install.md)
- [架构与开发规范](/cn/development/architecture.md)
- [测试体系](/cn/development/testing.md)
- [基准测试与内存工具](/cn/development/benchmark.md)
