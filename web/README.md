# Switchyard 控制台

本目录使用 Umi、React、TypeScript、Ory Elements 和 Ant Design。正式 `switchyard serve` 为登录和策略包页面提供同源 HTTPS，构建后的目录由其 `webRoot` 配置指定。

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
