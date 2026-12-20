# 文档

[English](../en/README.md) | 简体中文

Switchyard 的运维指南。项目概览见[仓库 README](../../README.zh-CN.md)。

## 指南

| 指南 | 内容 |
| --- | --- |
| [交付状态](status.md) | 已验证能力、证据及其不能证明的范围、已知限制 |
| [部署与运维](deployment.md) | 安装与升级、`serve` 配置、登录与账户、授权、节点接入、控制台、可观测性、审计 |
| [版本兼容表](compatibility.md) | 安装包、支持的平台与组件版本、安装与升级步骤、固件升级与回退 |
| [清单与角色绑定](inventory-and-binding.md) | 各平台原生清单、接口身份确认、角色绑定 |
| [离线意图分析](intent-analysis.md) | `analyze`、`evaluate`、`compare`、`diff`、`compile` |
| [混合路由](mixed-routing.md) | Linux 与 OPNsense 分阶段发布：回程、出口、入口保护、激活 |
| [Linux 节点](platform-linux.md) | 阻断安装、常驻路由节点、协调、路由与 WireGuard 诊断 |
| [OpenWrt 节点](platform-openwrt.md) | `fw4` 租约、阻断与路由安装、`procd` 服务、故障行为 |
| [OPNsense 节点](platform-opnsense.md) | 受管 PF 规则、安装与回执、本地恢复、上游防护 |
| [两站账户复制](postgres-replication.md) | PostgreSQL 双向逻辑复制范围、初始化顺序、冲突监控与处理、站点重建 |
| [etcd 快照与异地备份](backup.md) | 两套 etcd 的定时快照、异地复制、指标与告警、恢复演练与从快照恢复 |
| [备份、恢复与接管](recovery.md) | 维护、检查点、恢复审核、后继权威、节点接管 |
| [现网接管 Gate 检查表](takeover-gates.md) | 现网预备包（只读导出、脱敏、离线影子比对、发布候选）与 Gate 1425、1426 的人工检查表 |
| [现网切换与回滚手册](takeover-runbook.md) | `wrtdorm` 单站全控与下游 `opnsense` 切换、回读校验、回滚脚本、退出条件及双站部署切换 |
| [开发](development.md) | 构建、测试、API 生成、仓库检查、规范工作流 |

## 规范

权威的需求与设计以 YAML 保存在 [`spec/`](../../spec) 中：设计正文位于各文件的 `designDescriptions[].views[].description`，`requirements` 定义验收条件。

| 规范 | 内容 |
| --- | --- |
| [系统架构与术语](../../spec/shared/architecture.yaml) | 产品边界、包含与引用关系、模块组成、公开接口 |
| [组件](../../spec/shared/components.yaml)、[接口](../../spec/shared/interfaces.yaml)、[关系视图](../../spec/shared/views.yaml) | 模块职责、调用合同、数据交换与功能分配 |
| [设计决策](../../spec/shared/decisions.yaml) | 技术选型、复用方案、备选与取舍 |
| [资源发现与接入角色](../../spec/modules/inventory/design.yaml) | 原生名称、别名、稳定身份、可见性边界 |
| [策略包与规则语义](../../spec/modules/policy/design.yaml) | 规则顺序、默认与分流出口、备选、连接处理 |
| [核心计算器](../../spec/modules/compiler/design.yaml) | 固定输入、确定性计划、路径验证与解释 |
| [分布式协调](../../spec/modules/coordination/design.yaml) | etcd 权威、版本、`fencing`、故障恢复、漂移处理 |
| [Linux/OpenWrt](../../spec/modules/linux/design.yaml) | `nftables`/`RPDB`/BIRD 集成、所有权、重载与防泄漏 |
| [OPNsense](../../spec/modules/opnsense/design.yaml) | PF 路由、ACL、原生 API、FRR 与保存点 |
| [规则源与 DNS](../../spec/modules/rule-sources/design.yaml) | 现有规则导入、快照、解析集合与更新边界 |
| [API 与安全](../../spec/modules/api-security/design.yaml) | 类型化协议、并发、租户隔离、授权与审计 |
| [管理控制台](../../spec/modules/console/design.yaml) | 框架、信息结构、表格表单与真实安装状态 |
| [部署与性能](../../spec/modules/operations/design.yaml) | Kubernetes/k3s、多点部署、性能基线与观测 |
| [工程与 Git](../../spec/modules/engineering/design.yaml) | 模块依赖、版本管理、开发工作流与交付要求 |
| [验证规范](../../spec/modules/verification/design.yaml) | 原生平台测试、故障注入与发布判据 |
| [环境观察](../../spec/environment/baseline.yaml) | 已有设备的版本及限制（不等于产品兼容认证） |

验收证据以 JSON 记录保存在 [`verification/`](../../verification) 目录，每条记录均写明环境、版本与适用范围。

## 代码结构

| 层次 | 职责 | 代码 |
| --- | --- | --- |
| 核心计算器 | 基于冻结输入的纯计算：意图快照、地址/DNS 组、出口目标、确定性计划与解释；不依赖平台、数据库、网络或命令执行 | [`internal/compiler`](../../internal/compiler)、[`internal/domain`](../../internal/domain) |
| 控制器与服务 | 预览/提交、当前意图、角色绑定、对象库、出口目标、清单、节点接入、审计 | [`internal/controller`](../../internal/controller)、[`internal/service`](../../internal/service) |
| 协调与存储 | etcd 意图库与 `fencing`、PostgreSQL 身份与会话、外置发布制品 | [`internal/adapters`](../../internal/adapters) |
| 认证与授权 | Kratos 登录、会话、客户端与节点 mTLS、授权发布、提交策略 | [`internal/auth`](../../internal/auth) |
| 节点 agent | 清单采集、分阶段安装、`watch`/`follow`、回执、恢复 `fence` | [`internal/agent`](../../internal/agent)、[`internal/inventory`](../../internal/inventory) |
| 平台适配器 | `nftables`、Linux 路由、OpenWrt `fw4`、OPNsense PF/`configd` 原生组件 | [`internal/platform`](../../internal/platform) |
| 公共 API | Protobuf 契约及生成的 gRPC、HTTP 与 OpenAPI | [`api/switchyard/v1`](../../api/switchyard/v1)、[`api/openapi.yaml`](../../api/openapi.yaml) |
| 控制台 | 晴轨 Web 控制台 | [`web`](../../web) |
| 部署 | 容器镜像、Helm chart、`systemd` 单元、OPNsense 服务、告警规则 | [`deploy`](../../deploy) |

## 目录结构

```
api/            Protobuf 契约、生成的 Go/gRPC/HTTP 代码、OpenAPI
cmd/switchyard/ 唯一的 switchyard 二进制（服务、运维、节点与分析命令）
deploy/         Dockerfile、Helm chart、systemd 单元、OPNsense 服务、告警规则
docs/           用户文档（en、zh-CN）与示例
internal/       计算器、服务、适配器、agent、平台集成
spec/           权威 YAML 规范与任务记录
tools/          仓库检查脚本与固定版本的 ICSM 开发工具
verification/   验收证据
web/            晴轨控制台（Umi、React、Ant Design）
```
