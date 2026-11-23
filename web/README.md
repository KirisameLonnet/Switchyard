# 本地登录界面

此目录是登录界面初版，使用 Umi、React、TypeScript 和 Ory Elements。当前没有接入应用的生产认证或授权，也不提供账户注册。

使用 Node.js 24 和 npm 12，在已准备依赖缓存的环境中执行：

```sh
npm ci --offline --ignore-scripts
npm run patch:history
npm run typecheck
npm run build
npm test
```

运行时需要可信的同源 HTTPS 代理，将 `/self-service/login/browser`、`/self-service/login/flows` 和 `/self-service/login` 指向自托管 Kratos，且代理自身必须限制上游跳转、请求和响应；本目录没有实现或启用该代理。仅支持浏览器密码登录；不支持其他认证方法、账户恢复或上游指定的后续操作。页面显示的流程完成不代表应用授权成功。

Ory Elements 1.4.0 与 Kratos 26.2 已在隔离环境中完成浏览器登录测试；生产部署与恢复安全性仍需验证。本页面不提供注册、恢复或外部资源入口；实际环境仍须在服务端和网络层强制这些边界。

截至 2026-11-23，在线 npm 审计未报告高危或严重级别问题，仍有中低危依赖告警需要处理；上线前须重新审计。

可选浏览器冒烟测试使用本地准备好的 Chromium 可执行文件：

```sh
SWITCHYARD_CHROMIUM=/path/to/chromium npm run test:browser
```

该测试使用仅监听回环地址的模拟登录服务，并拒绝页面访问外部地址。真实 Kratos 的隔离浏览器测试见 `internal/integration/orybrowser/test_isolated.sh`；它使用测试专用代理，不代表生产代理已完成。

`patch:history` 是固定版本的兼容补丁：将 Umi 的 `@umijs/history` 导入适配到官方 `query-string` 10，未实现自定义解析器。脚本检查依赖版本及受补丁修改的 history 文件摘要；构建和测试会验证补丁已应用。正常安装的包完整性由锁文件校验。
