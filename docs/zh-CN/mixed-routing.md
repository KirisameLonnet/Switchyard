# Linux 与 OPNsense 混合分阶段发布

[English](../en/mixed-routing.md) | 简体中文

本文说明 Linux 与 OPNsense 混合拓扑下，v2 发布（`switchyard.mixed-route.release.v2`，见 [intent-analysis.md](intent-analysis.md)）在节点上的分阶段执行：回程准备、出口准备、入口保护、入口激活，以及常驻跟随、未签名激活的恢复和下游冲突保护。各平台节点的安装、配置与诊断见 [platform-linux.md](platform-linux.md) 和 [platform-opnsense.md](platform-opnsense.md)。

## 概述

### 阶段与顺序

一次初始发布按下列顺序推进，后一阶段核对前一阶段已签署的结果：

1. 回程准备（return）：核对实际回程路径。
2. 出口准备（egress）：核对出口选路。
3. 入口保护（protect-ingress）：安装或核对只阻断受管源的防护。
4. 入口激活（activate-ingress）：核对前三个阶段及（OPNsense）独立管理路径后，切换受管规则。
5. 常驻跟随（follow-stages）：持续处理初始发布，并在冲突和恢复场景保持保护。

### 谁签什么

- 每个阶段命令由节点用 `--sign-key` 指定的私钥签署阶段回执，并通过 Work mTLS 上报；签名先持久保存，再上报，响应丢失后可经另一 Work 副本精确重发。
- 两个平台省略 `--permit` 时，由 Work 返回该证书作用域的当前许可。
- 只有激活回执推进 Work 安装版本。
- 正式协调器先签发下游许可，读到同发布的 OPNsense 安装回执及新鲜签名观察后才签发依赖它的 Linux 许可。

### 通用约定

- 配置文件为私有节点配置，含只读恢复权威、作用域和 mTLS 接收端。
- `--refresh` 在阶段完成后重新核对并续报，原安装许可到期后也可执行。
- 阶段控制面入口（`assign-route-stages` 等）见 [intent-analysis.md](intent-analysis.md#v2-阶段控制面入口)。

## 阶段一：回程准备

### Linux

```sh
node-routed-prepare-return --config FILE --sign-key FILE [--permit FILE] [--refresh]
```

核对实际双栈直连回程并通过 Work mTLS 上报。

- 节点配置包含只读恢复权威、作用域、mTLS 接收端、`journalDirectory`、`returnTable` 与两条原生链租约。
- 冻结能力为 `linux.nodes[].return` 提供 `table` 和 `directRoutes`，每项登记原生 `interface` 与 `prefix`。

证据：[Linux 原生回程阶段验收](../../verification/linux-native-stage-return-2026-11-26.json) · [Linux 分阶段后继验收范围](../../verification/linux-staged-successor-native-2026-11-30.json) · [OPNsense 分阶段后继验收范围](../../verification/opnsense-staged-successor-native-2026-11-30.json) · [双平台联合后继验收](../../verification/mixed-native-successor-2026-11-30.json)

### 经 Linux 节点的过境回程

如果 OPNsense 的回复经过具有实际出接口的 Linux 节点，可在该 Linux 冻结回程能力中用 `transitRoutingContextId` 映射路径的选路上下文到 `table`。节点将逐流核对实际 FIB、进出接口、下一跳及 MTU。该版本支持无地址变换和无标记的 IP 回程。

证据：[混合过境回程编译及 Linux 原生验收](../../verification/linux-stage-transit-return-2026-11-26.json)

### OPNsense

```sh
node-opnsense-prepare-return --config FILE --sign-key FILE [--permit FILE] [--refresh]
```

领取 v2 回程阶段，核对 FIB 0 并经正式 Work mTLS 上报持久签名。

- 配置包含只读恢复权威、节点作用域和 mTLS 接收端。
- 完成后可加 `--refresh` 重新核对回程并续报，原安装许可到期后也可执行。

证据：[OPNsense 原生回程阶段验收](../../verification/opnsense-native-stage-return-2026-11-26.json) · [节点许可发现验收](../../verification/mixed-stage-discovery-2026-11-26.json)

## 阶段二：出口准备

`node-routed-prepare-egress` 和 `node-opnsense-prepare-egress` 使用同一节点配置和领取流程，分别持久保存出口阶段的签名，并支持 `--refresh`。

- Linux 核对受管标记所选的 RPDB、FIB 及已登记 WireGuard 状态。
- OPNsense 核对厂商网关模型、活动 PF 和 FIB 0 的实际下一跳。

证据：[原生出口准备验收](../../verification/mixed-native-stage-egress-2026-11-26.json)

## 阶段三：入口保护

### OPNsense

`node-opnsense-protect-ingress` 使用同一配置领取入口保护，确认活动 PF 的受管规则、默认拒绝顺序及接口。原生规则放宽时拒绝回执；配置还原后可重新核对，并用 `--refresh` 续报。

证据：[OPNsense 原生入口保护验收](../../verification/opnsense-native-stage-protect-2026-11-26.json)

### Linux

`node-routed-protect-ingress` 为初次发布安装只阻断本计划受管源的 nftables 防护。

- 持久记录核对分类链与原生前态，允许在中断后识别同一批规则和重发原签名。
- 完成后可用 `--refresh` 核对该批的活动防护。

证据：[Linux 原生入口保护验收](../../verification/linux-native-stage-protect-2026-11-26.json)

## 阶段四：入口激活

### Linux

`node-routed-activate-ingress` 使用相同的节点配置，核对已签署的出口、回程及入口保护后，在同一 nftables 事务切换两条受管链。

- 若原生写入中断，可按当前许可恢复原批；失去前置确认时，将仍受本批控制的链退回仅丢弃状态。
- Linux 初始激活收录后，`node-routed-activate-ingress --observe-protection` 可核对现行分类链和转发防护并续报。该观察引用原入口保护和激活两份不可变回执。原许可到期后仍可测量，完整路径就绪由对应阶段继续核对。

证据：[Linux 初始入口激活验收](../../verification/linux-native-stage-activation-2026-11-26.json) · [Linux 入口防护衔接验收](../../verification/linux-stage-guard-handoff-2026-11-26.json)

### OPNsense

```sh
node-opnsense-activate-ingress --config FILE --management FILE --sign-key FILE [--permit FILE] [--refresh]
```

核对三个准备阶段及独立管理路径，通过注册的 configd 动作写入受管网关并重载原生 PF。

- 首次激活要求本地恢复服务运行。
- 节点可经另一 Work 副本精确重发持久回执或复核现行网关。

证据：[OPNsense 初始入口激活验收](../../verification/opnsense-native-stage-activation-2026-11-26.json)

### OPNsense 未签名激活的恢复与重试

OPNsense 未产生阶段签名的激活会在截止后由本地服务核对并恢复，即使独立管理路径断开。已过期批次的原生回退确认、冻结目标依然匹配后，可在更高尝试栅栏下重新激活。

证据：[OPNsense 非确认批次恢复和重试验收](../../verification/opnsense-stage-recovery-retry-2026-11-26.json)

## 阶段五：常驻跟随

使用 `node-routed-follow-stages` 或 `node-opnsense-follow-stages` 并提供 `--config FILE --sign-key FILE`，可持续处理初始发布。

- Linux 节点自动领取当前入口激活许可，并在安装后核对活动防护。
- OPNsense 增加 `--management FILE` 时自动激活；省略此项时持续核对三个准备阶段。
- 节点重启后可经另一 Work 副本复核原生状态和既有签名。

证据：[节点常驻准备验收](../../verification/mixed-native-stage-follow-2026-11-26.json) · [常驻初始激活验收](../../verification/mixed-native-stage-follow-activation-2026-11-26.json)

## Linux 未签名激活的离线恢复

Linux 未签名的初始激活到期后，可用相同配置和密钥执行：

```sh
node-routed-recover-activation --config FILE --sign-key FILE
```

在 Work 离线时按本批日志恢复原保护。常驻节点也会检查本地到期恢复。

- 恢复保留原保护回执，并签署句柄变化后的新读回。
- Work 恢复后可对同一目标使用更高尝试栅栏重新安装。
- 外部修改保持冲突。

证据：[离线超时恢复与重新安装验收](../../verification/linux-stage-expiry-retry-2026-11-30.json)

## 下游签名冲突时的 Linux 上游保护

已确认的初始混合发布中，Linux 常驻节点可根据当前下游签名冲突进入受管源保护，保留原安装历史。原生冲突修复后，使用同一配置和密钥执行：

```sh
node-routed-change-guard --config FILE --sign-key FILE --action resume
```

经正式 Work 核对更高保护 fence 与新鲜依赖后恢复。通信失败保持原有转发或已进入的保护状态。非混合场景的 `dependencyConflictHold` 见 [platform-linux.md](platform-linux.md#冲突与依赖)。

证据：[Linux 上游保护与显式恢复验收](../../verification/mixed-linux-guard-change-2026-11-30.json) · [保护与恢复签名前中断验收](../../verification/mixed-linux-guard-crash-2026-11-30.json)

## 命令与阶段对照

| 阶段 | Linux 命令 | OPNsense 命令 | 要点 |
| --- | --- | --- | --- |
| 回程准备 | `node-routed-prepare-return` | `node-opnsense-prepare-return` | `--config`、`--sign-key`、可选 `--permit`、`--refresh`；Linux 核对双栈直连回程，OPNsense 核对 FIB 0 |
| 出口准备 | `node-routed-prepare-egress` | `node-opnsense-prepare-egress` | 同一配置与领取流程，支持 `--refresh` |
| 入口保护 | `node-routed-protect-ingress` | `node-opnsense-protect-ingress` | Linux 安装只阻断受管源的 nftables 防护；OPNsense 核对活动 PF 受管规则与默认拒绝顺序 |
| 入口激活 | `node-routed-activate-ingress`（可加 `--observe-protection`） | `node-opnsense-activate-ingress`（另需 `--management FILE`） | 核对前三阶段后切换受管规则；只有激活回执推进 Work 安装版本 |
| 常驻跟随 | `node-routed-follow-stages` | `node-opnsense-follow-stages` | `--config`、`--sign-key`；OPNsense 加 `--management FILE` 才自动激活 |
| 未签名激活恢复 | `node-routed-recover-activation` | 由本地恢复服务在截止后自动核对与恢复 | 更高尝试栅栏下重新安装 |
| 下游冲突保护 | `node-routed-change-guard --action resume` | `node-opnsense-change-guard --action resume`（见 [platform-opnsense.md](platform-opnsense.md)） | 经 Work 核对更高保护 fence 与新鲜依赖 |
