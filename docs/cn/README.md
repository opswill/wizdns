# WizDNS

WizDNS 是多协议 DNS 代理，可用于本机或局域网 DNS 转发、按规则分流、拦截和自定义回复。支持 Linux、macOS、FreeBSD 与 Windows。

- **接入与转发**：UDP、TCP、DoT、DoH、DoH3、DoQ。
- **规则与资源**：请求/响应匹配、本地或远程资源、域名和地址列表。
- **上游与缓存**：故障切换、竞速、负载分配，以及规则前/路由后的 DNS 缓存。
- **运行观测**：查询日志、Prometheus metrics、健康与状态接口。

## 选择你的使用方式

| 你想做什么 | 从这里开始 |
| --- | --- |
| 首次启动并验证 DNS 查询 | [快速开始](/cn/quick-start.md) |
| 下载对应平台归档或部署 Docker | [安装](/cn/install.md) |
| 了解项目架构、源码构建与测试 | [架构与开发规范](/cn/development/architecture.md) / [构建与打包](/cn/development/build.md) / [测试体系](/cn/development/testing.md) / [基准测试与内存工具](/cn/development/benchmark.md) |
| 添加加密监听、上游、分流或拦截规则 | [配置参考](/cn/configuration/overview.md) |
| 直接使用常见场景模板 | [场景示例](/cn/examples.md) |

配置文件使用 JSON，默认名为 `config.json`。启动时可用 `wizdns -c <文件路径>` 选择其他配置；修改配置后重启以应用。

- **编辑器补全与校验**：仓库根目录提供带中英文说明的 [config.schema.json](https://github.com/opswill/wizdns/blob/main/config.schema.json)，在配置顶层添加 `"$schema"` 即可在 VS Code 等编辑器中获得自动补全与校验。
- **在线文档**：本文档发布在 GitHub Pages（[https://opswill.github.io/wizdns/](https://opswill.github.io/wizdns/)），支持中文与 English 切换。
