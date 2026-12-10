# 晴轨控制台

[English](README.md) | 简体中文

本目录是 Switchyard 的 Web 控制台「晴轨 · Clear Track」，使用 Umi、React、TypeScript、Ory Elements 和 Ant Design。正式环境由 `switchyard serve` 以同源 HTTPS 提供登录和控制台页面，构建后的目录由其 `webRoot` 配置指定。

协议字段以 [Protobuf 契约](../api/switchyard/v1) 和 [OpenAPI](../api/openapi.yaml) 为准。信息架构、交互规则和视觉标准见[控制台规范](../spec/modules/console/design.yaml)。

## 目录

| 路径 | 内容 |
| --- | --- |
| `src/api` | 基于 `openapi-fetch` 的 API 客户端，TypeScript 类型由 OpenAPI 生成 |
| `src/auth` | 基于 Ory Elements 的登录与会话处理 |
| `src/pages`、`src/components` | 控制台页面与共用组件 |
| `src/theme` | 晴轨主题 token |
| `tests/` | 单元测试（`*.test.cjs`）与浏览器冒烟测试 |
| `scripts/patch-history.cjs` | 固定版本的兼容补丁：将 Umi 的 `@umijs/history` 导入适配到官方 `query-string` 10，未实现自定义解析器；脚本检查依赖版本及受补丁修改文件的摘要 |
| `design-review/` | 作为设计参考保留的原型与截图（`proposal/`、`current/`、`implementation/`） |

## 构建与测试

使用 Node.js 24 和 npm 12：

```sh
npm ci --ignore-scripts
npm run patch:history     # 未打补丁时 build、test、typecheck 会拒绝运行
npm run typecheck
npm test
npm run build
```

在仓库根目录执行 `make api-generate` 可重新生成 OpenAPI 及 TypeScript 类型，`make api-check` 校验生成物是否最新。

可选的浏览器冒烟测试使用本地 Chromium 可执行文件验证登录边界：

```sh
SWITCHYARD_CHROMIUM=/path/to/chromium npm run test:browser
```

连接正式服务及真实 Kratos、PostgreSQL 和 etcd 的浏览器工作流使用项目隔离测试的 `serve-console` 模式。证据：[验收记录](../verification/control-console-2026-11-25.json)。

## 本机调试环境

[`tools/console-debug.sh`](../tools/console-debug.sh) 让控制台连接隔离的 Kratos、PostgreSQL、双 etcd 和正式 `serve`。

- 需要：`DOCKER_HOST`、`SWITCHYARD_ETCD_TEST_BINARY`、`SWITCHYARD_CHROMIUM`，以及已完成的前端构建。
- 默认入口：`https://127.0.0.1:8443/login`。设置 `SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP` 可监听指定本机 IPv4，HTTPS 证书和同源登录地址随之调整。
- 测试库只有一个账号 `admin` / `admin`，仅存在于该环境，每次重启都会重置。正式产品密码策略保持原样。
- 证书与可用作用域写入 `$SWITCHYARD_CONSOLE_DEBUG_STATE`（默认 `~/.cache/switchyard/console-debug`）。
- 该模式持续运行至终端停止，构建后的前端自动同步。
- 此模式下的清单为签名合成测试输入，不能作为原生网络安装验收。
