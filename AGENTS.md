# Switchyard 开发约定

先读 [README.md](README.md) 的文档索引，再读 [.agents/skills/icsm/SKILL.md](.agents/skills/icsm/SKILL.md)。ICSM 是本项目明确指定的开发工具，必须使用。

## 规范与工作记录

- 当前需求、架构、接口、决策及验证要求的权威是 `spec/**/*.yaml`。正文使用中文，技术标识使用英文。
- `designDescriptions[].views[].description` 是可直接阅读的设计正文；`requirements` 定义可验证的约束。README 只负责导航、安装和当前交付状态。
- 不建立第二份 Markdown 设计、里程碑、阶段路线图或 `tasks.md`。任务只由 ICSM 持久化在 `spec/tasks.yaml`。
- 使用 `./tools/icsm-cli status --json`、`todo --no-claim --json`、`validate --json` 获取状态。字段和命令以 `schema --json`、`commands --json` 及 CLI help 为准。
- 禁止为了解工具行为读取 ICSM 的源码、构建产物或依赖实现；遵守 skill 的公开契约边界。Switchyard 自身的实现不受此工具内部边界限制。
- 修改规范后先 validate，再 dry-run，再按已授权任务 reconcile。显式使用 `--no-commit`，审阅差异后统一创建 Git 提交；不启动后台 reconcile。
- 任务状态只能通过 CLI/MCP 生命周期命令更改。自动生成的任务和 Gate 保留并正常处理，不能删除来消除待办。
- 不能把文档校验通过记为路由、隔离、故障恢复或吞吐测试通过。证据必须说明环境、版本和适用范围。

## 产品边界

- Go 实现控制器、核心计算器、协调器及节点 agent。复用 BIRD、nftables、Linux RPDB、OPNsense PF/FRR。项目不引入 Python 运行时。
- 接入角色以租户、节点、接入点和局部身份为边界；同一设备换接入点产生独立角色，不自动继承策略。
- 节点和接口名字来自原生配置，别名独立保存。禁止用具体地点、主机名或接口显示名作为产品逻辑分支。
- 不管理 WireGuard 授权、不创建跨站隧道、不接管代理订阅和代理生命周期。只使用经验证可达的现有接口及链路。
- etcd 是产品网络意图的唯一权威；本地快照、缓存、统计和 UI 均不能反向覆盖意图。
- 外部修改冲突、不可识别源流量、未知版本、不可达出口必须显式报告；不得靠隐式直连或持续覆盖掩盖。
- 实际路由修改必须通过受控平台适配器及已验证的变更流程。当前文档工作不授权修改生产网络。

## 工程与 Git

- 核心纯计算模块不依赖平台、数据库、网络或命令执行。发现、计算、协调、执行、遥测和界面分开。
- 公共协议由 Protobuf 定义并生成 HTTP/OpenAPI 与客户端。能力差异必须可检测，不得静默忽略字段。
- UI 使用成熟框架和组件；表格、表单、规则顺序、差异预览、安装状态是主流程。不要营销文案、示例站点、装饰性指标或讲设计理念的小字。
- `main` 保持可审阅；功能使用短分支，提交包含规范/实现/验证的对应变更。保护分支依赖远端设置，未配置不得宣称已启用。
- 继承用户现有 Git 作者。禁止机器人作者、密钥、令牌、真实代理凭据或未脱敏设备配置入库。
- 开发工具版本由 submodule gitlink 和 `tools/icsm.lock.json` 固定，复制的 skill 必须与该版本一致。升级时同步更新并验证。
- 完成前运行 `make check`；涉及 MCP 接线时增加 `make mcp-smoke`。根据实际功能补充规范要求的验证，不为纯文案变更制造无意义测试。
