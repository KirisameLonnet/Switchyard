# Switchyard 控制台

本目录使用 Umi、React、TypeScript、Ory Elements 和 Ant Design。正式 `switchyard serve` 为登录和策略包页面提供同源 HTTPS，构建后的目录由其 `webRoot` 配置指定。

## agy 设计接手入口

先读[控制台规范](../spec/modules/console/design.yaml)的第一个视图 `context`（agy 接手简报）：包含用户任务、页面现状、API 能力与缺口、三个代表性流程，以及 agy 设计 / GPT 实施的交付约定。首轮不必阅读全部后端或生成协议；字段细节按需查同文件的 `interaction` 和 [OpenAPI](../api/openapi.yaml)。当前完整前端任务是 `icsm-937`，通过项目 ICSM 查询和更新。

可以直接把下面这段交给 agy：

> 请先遵循仓库 AGENTS.md，再读 spec/modules/console/design.yaml 的 context 视图（agy 接手简报）。你负责 Switchyard 全部前端规范、用户操作逻辑、UI/UX 和美学设计，现有布局可以重做。首轮请交付信息架构、视觉/组件规则，以及角色绑定、策略预览和安装排障三个代表性流程的设计。采用一个明确的主方案，按需提供少量关键组件或原型。GPT 负责规范落盘、全量实现、后端配合、联调、测试与修复，你集中做设计决定和阶段验收。先读精简简报，不必调查整个仓库或搭建后端环境。

现有页面初始画面：[角色](design-review/current/subjects.png)、[节点](design-review/current/nodes.png)、[策略](design-review/current/policies.png)、[安装记录](design-review/current/installations.png)。这些是未连接后端、未查询数据的现状截图，不是设计稿或联调验收；版本、视口和限制见 [capture.json](design-review/current/capture.json)。完整数据态与后续设计对照由 GPT 提供。

## 构建与验证

使用 Node.js 24 和 npm 12，在已准备依赖缓存的环境中执行：

```sh
npm ci --offline --ignore-scripts
npm run patch:history
npm run typecheck
npm run build
npm test
```

策略包页面使用从 [OpenAPI](../api/openapi.yaml) 生成的 TypeScript 类型。`make api-generate` 更新生成物，`make api-check` 校验版本一致性。

可选浏览器冒烟测试使用本地准备好的 Chromium 可执行文件：

```sh
SWITCHYARD_CHROMIUM=/path/to/chromium npm run test:browser
```

该测试验证浏览器登录边界。连接正式服务及真实 Kratos、PostgreSQL 和 etcd 的浏览器工作流使用项目隔离测试的 `serve-console` 模式。[验收记录](../verification/control-console-2026-11-25.json)

`patch:history` 是固定版本的兼容补丁：将 Umi 的 `@umijs/history` 导入适配到官方 `query-string` 10，未实现自定义解析器。脚本检查依赖版本及受补丁修改的 history 文件摘要；构建和测试会验证补丁已应用。正常安装的包完整性由锁文件校验。
