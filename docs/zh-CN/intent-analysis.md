# 本地意图分析与编译

[English](../en/intent-analysis.md) | 简体中文

本文介绍 `switchyard` 的离线分析与编译命令：`analyze`、`evaluate`、`compare`、`diff`、`compile`，以及混合发布编译器版本 `switchyard.mixed-route.release.v1` 和 `v2`。`analyze`、`evaluate`、`compare`、`diff`、`compile` 在本机离线运行，只读取指定的本地普通文件，不执行任何网络变更。它们的输出不是路径安全证明，也不是可安装计划的证明；实际路径安全和安装状态需另行验证。

分阶段下发混合发布的运维流程见 [mixed-routing.md](mixed-routing.md)，Linux 节点侧的安装与观察见 [platform-linux.md](platform-linux.md)，OPNsense 节点侧见 [platform-opnsense.md](platform-opnsense.md)。

## 命令一览

| 命令 | 用途 | 输入 | 输出 |
| --- | --- | --- | --- |
| `analyze` | 对单份意图快照做离线分析 | `--tenant`、`--version`、`--file`（意图 JSON） | JSON 格式的规则来源和有限诊断，以及输入内容的 SHA-256 |
| `evaluate` | 对单条流量做离线策略求值 | 同上，加 `--src`、`--dst`，可选 `--protocol`、`--port`、`--available`、`--unavailable` | 该流量的求值结果 |
| `compare` | 比较基线与候选快照对同一条流量的求值 | 基线与候选的版本和文件，加流量与出口状态参数 | 两侧各自的版本、内容摘要、求值结果，以及 `match` 与 `outcome` |
| `diff` | 查看两份快照中已解析规则的结构差异 | 基线与候选的版本和文件 | 规则增删、顺序与字段变化、默认动作及相关地址来源 |
| `compile` | 用四类冻结快照编译纯阻断策略 | 意图、清单、能力、规则来源四份快照及各自版本，加 `--compiler-version` | 租户的 Linux nftables 计划及其摘要；混合编译器输出双平台制品 |
| `project-route-plan` | 按 PlanHash 从混合制品取出单作用域制品 | `--plan`、`--plan-hash`、`--node`、`--namespace`、`--platform` | 单作用域制品 |

## analyze：分析单份意图

使用现有意图 JSON 文件运行离线分析，明确指定文件所属租户和快照版本：

```sh
go run ./cmd/switchyard analyze --tenant TENANT --version VERSION --file PATH
```

命令输出 JSON 格式的规则来源和有限诊断，并计算输入内容的 SHA-256。它只读取指定的本地普通文件；目前支持 Unix 平台，其他平台会拒绝运行。结果不是完整验证、路径安全证明或可安装计划，也不会执行网络变更。

## evaluate：单条流量求值

也可对单条流量进行离线策略求值：

```sh
go run ./cmd/switchyard evaluate --tenant TENANT --version VERSION --file PATH \
  --src SOURCE_IP --dst DESTINATION_IP --protocol 6 --port 443 \
  --unavailable PRIMARY_EGRESS --available BACKUP_EGRESS
```

- 协议使用 IP 协议号；协议和端口可省略，表示未知。
- `--available` 与 `--unavailable` 可重复提供不同出口；没有声明的出口状态为未知，求值不会将其当作不可用或自动直连。
- 此操作假定策略已经绑定到要分析的主体，出口状态由用户提供；结果不证明实际可达、ACL 或安装安全。

## compare：基线与候选对比

对比同一租户的基线和候选快照对一条流量的求值：

```sh
go run ./cmd/switchyard compare --tenant TENANT \
  --baseline-version BASE_VERSION --baseline-file BASE_PATH \
  --candidate-version NEW_VERSION --candidate-file NEW_PATH \
  --src SOURCE_IP --dst DESTINATION_IP --protocol 6 --port 443 \
  --unavailable PRIMARY_EGRESS --available BACKUP_EGRESS
```

两侧共享流量和用户提供的出口状态，输出各自的版本、内容摘要和求值结果。

- `match` 只比较命中的规则 ID 或默认动作是否相同，不证明两份快照的规则定义或身份相同。
- `outcome` 比较状态、原因和选定出口；显式阻断与出口全部不可用导致的阻断不同。无法确定时为 `unknown`。
- 输入或计算出错时不输出部分对比。
- 结果只覆盖指定流量，不是完整语义差异或安装安全证明。

## diff：规则结构差异

也可离线查看两份快照中已解析规则的结构差异：

```sh
go run ./cmd/switchyard diff --tenant TENANT \
  --baseline-version BASE_VERSION --baseline-file BASE_PATH \
  --candidate-version NEW_VERSION --candidate-file NEW_PATH
```

输出包含规则增删、顺序与字段变化、默认动作及相关地址来源。流量比较覆盖双方规则诱导的 IPv4、IPv6、协议与传输目的端口类别。正式预览可展示受影响示例以及无法判定或超过计算上限的状态。实际路径安全和安装状态需另行验证。

证据：[流量比较验收记录](../../verification/policy-impact-2026-11-25.json)

## compile：编译 Linux 阻断计划

使用四类本地冻结快照编译纯阻断策略，输出租户的 Linux nftables 计划及其摘要。入口和能力快照格式见[核心计算器](../../spec/modules/compiler/design.yaml)。

```sh
go run ./cmd/switchyard compile --tenant TENANT --compiler-version COMPILER_VERSION \
  --intent INTENT_FILE --intent-version INTENT_VERSION \
  --inventory INVENTORY_FILE --inventory-version INVENTORY_VERSION \
  --capabilities CAPABILITIES_FILE --capabilities-version CAPABILITIES_VERSION \
  --rule-sources SOURCES_FILE --rule-sources-version SOURCES_VERSION
```

编译只读取指定快照。隔离测试通过 Linux 内核验证了生成事务对 IPv4/IPv6 入口的作用范围。

证据：[隔离验证记录](../../verification/linux-block-compile-2026-11-25.json)

## 混合编译器 v1

以 `--compiler-version switchyard.mixed-route.release.v1` 可生成 Linux 与 OPNsense 混合制品。正式预览、提交和制品下载也支持该编译器。

- 混合清单与能力快照各自包含 `linux`、`opnsense` 两段。
- 制品绑定两个平台的原生计划、一份依赖图及单个 PlanHash。
- `explain-plan` 用该哈希解释具体入口；Work 按节点报告确认进度。
- 正式协调器先签发下游许可，读到同发布的 OPNsense 安装回执及新鲜签名观察后才签发依赖它的 Linux 许可。
- 已激活上游的故障补偿和真实混合转发仍待联测。

证据：[混合离线编译验证](../../verification/mixed-route-compiler-2026-11-25.json) · [正式混合发布联测](../../verification/mixed-route-formal-release-2026-11-26.json) · [正式自动协调验收](../../verification/opnsense-automatic-follow-2026-11-26.json)

## 混合编译器 v2

以 `--compiler-version switchyard.mixed-route.release.v2` 可离线编译新版混合快照，分开入口保护、回程准备及入口激活，`explain-plan` 可按 PlanHash 核对 PF 回程选路。

指定同一哈希，可取出单作用域制品：

```sh
switchyard project-route-plan --tenant TENANT --plan FILE --plan-hash SHA256 --node NODE --namespace NAMESPACE --platform linux|opnsense
```

正式发布按冻结能力快照选择 v1 或 v2。v2 已支持两个平台的初始原生激活；Linux 分阶段后继已实测原版、收紧版及复制原意图的新版本，并覆盖进程中断后的离线过期恢复和重试。OPNsense 分阶段后继已在单节点实测 B→A→B 网关切换和原签名/原生日志归档。同一双平台拓扑也已实测三版本自动推进、Linux 未确认写后离线恢复、逐版双栈放行/拒绝及四条既有 TCP 连接保留。跨权威代次接管及其余能力组合仍在实现。

证据：[分阶段编译和原生 FIB-0 观察验收](../../verification/mixed-stage-compiler-2026-11-26.json) · [作用域制品验证](../../verification/mixed-stage-projection-2026-11-26.json)

## v2 阶段控制面入口

v2 运维入口 `assign-route-stages`、`issue-route-stage`、`claim-route-stage` 和 `record-route-stage-receipt` 使用私有 `--config` 与 `--input`。这些入口属于发布控制流程，不是离线只读命令。

- 分配输入绑定发布和节点作用域。
- 签发再指定阶段、操作 ID 和有效秒数。
- 领取输入为完整许可，收录输入为节点签名阶段回执。
- 已登记证书的节点可通过 Work mTLS 的 `ClaimRouteStage` 和 `RecordRouteStageReceipt` 领取与收录。
- 只有激活回执推进 Work 安装版本。

各阶段在节点上的执行见 [mixed-routing.md](mixed-routing.md)。

证据：[正式混合阶段控制面验收](../../verification/mixed-stage-authority-2026-11-26.json) · [正式节点 mTLS 验收](../../verification/mixed-stage-mtls-2026-11-26.json)
