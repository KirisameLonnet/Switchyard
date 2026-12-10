# 维护与独立恢复

[English](../en/recovery.md) | 简体中文

本文说明在需要把意图库与身份库迁移到新集群、或在失去原集群后，如何通过“进入维护、封存检查点、恢复审核、保留后继代次、恢复授权、节点接管、正式启用”这条严格有序的流程，把控制面交给一个新的后继权威。流程中每一步都有独立的验收记录，链接为仓库内相对路径。

## 概览

定时快照、异地复制、备份指标与从快照恢复的步骤见 [etcd 快照与异地备份](backup.md)。本文的维护与恢复审核处理权威迁移；日常快照不替代它们。

### 恢复要达成什么

恢复的结果是：新的后继代次（`nextEpoch`）取得独立权威的写权限，正式 `serve` 使用新 epoch、恢复后的存储和受限运行凭据；已安装在节点上的规则保持不变，节点持久 fence 拒绝旧代次。除最后的 `activate-recovered-authority` 外，控制面在整个过程中始终处于维护状态。

### 涉及的角色与配置

| 配置 | 用途 | 关键字段 |
| --- | --- | --- |
| 运维配置 `OPERATOR_CONFIG` | 进入维护、`checkpoint-authority`、`prepare-node-takeover` | 沿用既有运维配置 |
| 身份恢复配置 `IDENTITY_RECOVERY_CONFIG` | 身份库检查点与恢复审核 | `recoveryAuthority`、`intentRoot`、`principalBinding`、`productPostgresDSN`、`kratosPostgresDSN`、`kratosSchema`、`productPostgresClusterId`、`kratosPostgresClusterId` |
| 恢复配置 `RESTORE_CONFIG` | 恢复审核与读取已封存制品 | 目标集群 `etcd` mTLS 连接、`restoredClusterId`、原意图命名空间、退役代次的 `recoveryAuthority` |
| 恢复预留配置 `RECOVERY_RESERVATION_CONFIG` | 从保留后继代次到正式启用的全部步骤 | 身份恢复配置加 `restoredIntent`、`restoredIntentClusterId`、`restoredIntentServerKeySha256`、`recoveryId`、`nextEpoch`；启用时另加 `restoredIntentOperator`、`restoredKratos` |
| 恢复轮次配置 `RECOVERY_CONFIG` | 节点与路由恢复轮次（`prepare/record/confirm-node-recovery`、`prepare/record/confirm-route-recovery`） | `etcd`、`recoveryAuthority`、`recoveryId`；更换轮次时加 `previousRecoveryId` |
| 节点配置 `NODE_CONFIG` | 节点原生核对与接管 | 现有节点配置加 `recoveryId` 或 `nextEpoch`、`restoredIntent` 等 |

凭据原则：每一步只授予该步所需的读写权限，后文各阶段逐一列出。

### 恢复期间保持维护的内容

维护关闭新会话、账号及授权变更。维护配置增加可选的 `identity`，其中 `postgresDSN` 与 `principalBinding` 指定用于排空已获准操作的身份库。正式浏览器请求和账户运维共用该身份库上的准入锁。`disable-account` 的私有配置也须包含 `etcd` 与 `recoveryAuthority` 以验证活动代次。

候选后继在保留、授权、节点接管各阶段都保持维护；后继写权限只在恢复握手后的 `activate-recovered-authority` 才启用。

证据：[身份维护隔离验收](../../verification/identity-maintenance-2026-11-25.json)

### 重试通则

每个命令在结果未知时都使用相同命令和相同配置重试；精确重试执行同样的核对并返回原结果。各阶段另有特殊说明时以阶段为准。

## 运行手册

下列八个阶段必须按顺序执行。

### 1. 进入维护

目的：冻结新会话、账号与授权变更，使后续封存的是一个静止的代次。

前置条件：已有运维配置；若需排空身份库中已获准的操作，在维护配置中增加 `identity`（`postgresDSN`、`principalBinding`）。

操作：使用权限分离的运维凭据进入维护，关闭旧代次，然后继续第 2 步。该运维配置包含意图集群连接 `etcd`、独立恢复权威 `recoveryAuthority`，以及可选的 `identity`。重新签发仍需恢复对账和节点验证。

```sh
switchyard maintenance --config OPERATOR_CONFIG
```

重试规则：账户运维（如 `disable-account`）使用含 `etcd` 与 `recoveryAuthority` 的私有配置验证活动代次。

证据：[身份维护隔离验收](../../verification/identity-maintenance-2026-11-25.json) · [旧快照封锁验证](../../verification/serve-restore-2026-11-25.json)

### 2. 封存检查点

目的：把封存代次的意图内容摘要和身份库摘要保存到独立权威。

前置条件：已进入维护并完成维护封存。

1. （须在首次签发时、进入维护之前配置）为计划内身份恢复，在首次签发配置的 `initialHead.identityOrigin` 固定 `principalBinding` 及 `product`、`kratos` 各自的 `clusterId`、`database` 和 `schema`。集群 ID 为 PostgreSQL `pg_control_system()` 中 `system_identifier` 的十进制字符串。
2. 使用同一运维配置，将该封存代次的意图内容摘要写入独立权威：

   ```sh
   switchyard checkpoint-authority --config OPERATOR_CONFIG
   ```

3. 保存身份库成对摘要：

   ```sh
   switchyard checkpoint-identity --config IDENTITY_RECOVERY_CONFIG
   ```

   `IDENTITY_RECOVERY_CONFIG` 包含 `recoveryAuthority`、`intentRoot`、`principalBinding`、`productPostgresDSN`、`kratosPostgresDSN`、`kratosSchema`、`productPostgresClusterId` 和 `kratosPostgresClusterId`。

重试规则：结果未知时用同一配置重试。

证据：[成对身份恢复验收](../../verification/identity-restore-pair-2026-11-25.json)

### 3. 恢复审核

目的：确认恢复到新集群的内容与封存时一致；审核成功后仍保持维护。

前置条件：第 2 步完成；数据已恢复到目标 PostgreSQL 与目标 etcd 集群。

1. 身份库审核。恢复到不同 PostgreSQL 集群后，在 `IDENTITY_RECOVERY_CONFIG` 中配置目标 DSN 和目标集群 ID；远程数据库使用主机名验证 TLS：

   ```sh
   switchyard audit-identity-restore --config IDENTITY_RECOVERY_CONFIG
   ```

2. 意图库审核，核对封存快照的恢复结果。恢复配置使用目标集群的 `etcd` mTLS 连接和 `restoredClusterId`，并沿用原意图命名空间及退役代次的 `recoveryAuthority`：

   ```sh
   switchyard audit-restore --config RESTORE_CONFIG
   ```

3. 保持维护时读取已封存的精确制品：

   ```sh
   switchyard read-restored-release --config RESTORE_CONFIG --tenant TENANT --resource RESOURCE --work WORK
   ```

   命令核对独立 checkpoint 和完整恢复命名空间，返回 `GetCommitWorkArtifactResponse` JSON；配置凭据须具备完整封存范围读取权。制品、清单或权威不符时拒绝输出。混合 v1/v2 均可交给 `explain-plan` 和 `project-route-plan` 核对；v1 投影返回对应平台节点制品，v2 返回分阶段节点制品。此读取不启用后继写权限。

外置制品：含外置制品的历史要求在封存、恢复审核和后继恢复配置中提供同一制品存储的 `releaseObjects`，运维凭据只需读取。清单或原字节不可验证时保持维护。恢复精确对象后可继续签发，节点仍从作用域 etcd 记录接管。

重试规则：审核命令可重复运行；审核成功后仍处于维护状态。

证据：[恢复核对隔离验证](../../verification/restore-checkpoint-2026-11-25.json) · [混合制品恢复验收](../../verification/mixed-release-restore-2026-11-30.json) · [跨存储恢复验收](../../verification/s3-checkpoint-recovery-2026-11-25.json) · [成对身份恢复验收](../../verification/identity-restore-pair-2026-11-25.json)

### 4. 保留后继代次

目的：在独立权威登记一个后继候选，固定其 `recoveryId` 与 `nextEpoch`。

前置条件：身份库已恢复，并已收齐当前节点轮次的签名回执（见下方“节点签名水位”）。

#### 节点签名水位

首次签发的 `initialHead.recoverySigners` 可以为每个受管作用域固定 Ed25519 公钥。记录包含 `scope` 中的 `tenantId`、`nodeId`、`namespaceId` 以及无填充 Base64URL 编码的 `ed25519PublicKey`，按编码后的作用域键顺序排列。封存后：

1. 用含 `etcd`、`recoveryAuthority` 和 `recoveryId` 的配置运行 `prepare-node-recovery`；更换轮次时附上 `previousRecoveryId`。
2. 节点读回并签名，密钥文件为节点独占的 32 字节 Ed25519 seed：

   ```sh
   switchyard node-inspect --config NODE_CONFIG --recovery-id ID --sign-key SEED_FILE
   ```

3. 运维收录回执，再核对登记集合：

   ```sh
   switchyard record-node-recovery --config RECOVERY_CONFIG --proof PROOF_JSON
   switchyard confirm-node-recovery --config RECOVERY_CONFIG
   ```

节点额外需要独立权威的当前轮次及自身挑战键读权限。节点单机原生核对（`node-inspect --plan`）及多数派失效联测属于 Linux 节点内容，见 [platform-linux.md](platform-linux.md#封存后的节点核对)。

证据：[签名水位隔离验收](../../verification/node-recovery-signatures-2026-11-25.json) · [节点原生核对记录](../../verification/linux-node-inspection-2026-11-25.json) · [双集群与双栈联测](../../verification/linux-native-quorum-2026-11-25.json)

#### 保留命令

身份库恢复并收齐当前节点轮次的签名回执后：

```sh
switchyard reserve-recovered-authority --config RECOVERY_RESERVATION_CONFIG
```

在身份恢复配置的基础上加入：

- `restoredIntent`：新集群的 mTLS 连接及原命名空间；
- `restoredIntentClusterId`；
- `restoredIntentServerKeySha256`：服务端公钥摘要数组；
- `recoveryId`；
- `nextEpoch`。

同一前序代次只有一个候选，精确重试执行同样的核对。候选保持维护，后继写权限需在恢复握手后激活。

证据：[后继代次隔离验证](../../verification/recovery-reservation-2026-11-25.json)

### 5. 路由恢复证明（仅混合 v2）

目的：在混合 v2 路由下，核对精确封存的全部路由节点、原激活及发布历史，逐节点保存源签名。

前置条件：第 4 步完成；源节点可使用其阶段节点配置（旧意图集群可离线）。

1. 运维准备、收录并核对。配置包含 `etcd`、`recoveryAuthority` 和 `recoveryId`；替换准备使用 `previousRecoveryId`，收录使用 `--proof FILE`：

   ```sh
   switchyard prepare-route-recovery --config RECOVERY_CONFIG
   switchyard record-route-recovery --config RECOVERY_CONFIG --proof FILE
   switchyard confirm-route-recovery --config RECOVERY_CONFIG
   ```

2. 源节点分别运行（PF 另须 `--management FILE`）：

   ```sh
   switchyard node-routed-inspect-recovery --config FILE --sign-key FILE --projection FILE
   switchyard node-opnsense-inspect-recovery --config FILE --sign-key FILE --projection FILE --management FILE
   ```

   现有阶段节点配置增加 `recoveryId`，独立权威只读权限覆盖原 head/epoch/checkpoint、当前路由恢复轮次指针和自身挑战。投影须为原 Work 的精确作用域制品。

工具逐节点保存签名并拒绝缺失、伪造或旧轮次；源汇总已接入后继候选，按已声明的首次阻断及路由集合全部核对，缺任一节点时保持维护。节点在执行锁内核对真实原生状态并持久保存源签名，重试返回相同原件。该命令仍不推进接管 fence 或启用后继。

证据：[控制面源证明联测范围](../../verification/route-recovery-round-2026-12-01.json) · [旧意图库停止后的双平台源证明联测](../../verification/mixed-native-recovery-source-2026-12-01.json)

### 6. 恢复授权

目的：在恢复后的两个存储中把租户授权代次推进到后继清单。

前置条件：后继代次已保留。三条命令都使用同一个 `RECOVERY_RESERVATION_CONFIG`，正式控制面仍处于维护。

1. 核对两份恢复库的租户授权，并在独立权威保存递增代次清单；清单绑定同一后继，拒绝未完成或互相矛盾的授权：

   ```sh
   switchyard prepare-recovered-grants --config RECOVERY_RESERVATION_CONFIG
   ```

2. 在恢复后的 PostgreSQL 中原子推进授权代次。该阶段由拥有目标身份库写权限的运维账号执行，意图集群和正式服务保持维护；超时或丢失输出后使用同一配置重试：

   ```sh
   switchyard stage-recovered-grant-ledger --config RECOVERY_RESERVATION_CONFIG
   ```

3. PostgreSQL 推进成功后推进意图授权栅栏。运维凭据需要更新恢复意图库中的租户授权栅栏，并在独立权威记录核对结果；命令可续跑已经完整推进部分租户的恢复，两个写入门仍保持封存：

   ```sh
   switchyard stage-recovered-grant-fences --config RECOVERY_RESERVATION_CONFIG
   ```

证据：[恢复授权清单隔离验证](../../verification/recovery-grants-2026-11-25.json) · [PostgreSQL 授权恢复隔离验证](../../verification/recovery-grant-ledger-2026-11-25.json) · [意图授权栅栏隔离验证](../../verification/recovery-intent-grants-2026-11-25.json)

### 7. 节点接管

目的：让每个节点保留已安装规则，同时持久推进 fence，使旧代次被本地执行入口拒绝。

前置条件：第 6 步完成，控制面保持维护。

1. 运维使用同一运维配置准备接管：

   ```sh
   switchyard prepare-node-takeover --config OPERATOR_CONFIG
   ```

2. Linux 节点在现有节点配置中增加 `nextEpoch`、使用新只读凭据的 `restoredIntent` 及 `restoredIntentServerKeySha256`，然后运行：

   ```sh
   switchyard node-stage-takeover --config NODE_CONFIG --sign-key KEY_FILE
   ```

3. 运维收录各节点回执并核对全部节点：

   ```sh
   switchyard record-node-takeover --config RECOVERY_RESERVATION_CONFIG --receipt FILE
   switchyard confirm-node-takeover --config RECOVERY_RESERVATION_CONFIG
   ```

节点保留已安装规则并持久推进 fence，控制面仍保持维护。

#### 混合 v2

混合 v2 使用同一 `prepare-node-takeover` / `confirm-node-takeover`，路由节点分别运行（均提供 `--config FILE --sign-key FILE`，PF 另提供 `--management FILE`）：

```sh
switchyard node-routed-stage-takeover --config FILE --sign-key FILE
switchyard node-opnsense-stage-takeover --config FILE --sign-key FILE --management FILE
```

配置增加 `nextEpoch`、新集群只读 `restoredIntent` 和 `restoredIntentServerKeySha256`。独立权威权限须覆盖原 head/epoch/checkpoint 和自身路由接管挑战；新集群权限只覆盖镜像及该作用域精确分配、历史、当前许可和激活。运维通过 `record-route-takeover --receipt FILE` 收录。节点持久 fence 在输出前生效，旧代次被本地执行入口拒绝。同一 Linux/PF 双栈拓扑已实测旧意图库停止、逐节点持久接管、旧集群和旧控制器复活隔离，以及新代次正式启用后的版本发布和原生安装。

启用混合路由后，运行凭据还需只读原 epoch 的 `headKey/successors/<epoch>/node-takeover/routes/receipt/<tenant>/<node>/<namespace>`，各段使用现有 Base64URL 无填充编码；只授已登记作用域的精确键。首次新版本分配绑定该原签名和原确认水位，节点同时核对本机持久 fence；后续同代次发布使用普通前序。缺少证明或权限时保持拒绝，并保留可验证的原安装确认。

重试规则：节点命令的精确重试返回相同原件。

证据：[节点接管隔离验证](../../verification/recovery-node-takeover-2026-11-25.json) · [双平台原生接管验收](../../verification/mixed-native-takeover-2026-12-01.json) · [接管后发布控制面验收范围](../../verification/mixed-recovered-publication-2026-12-01.json)

### 8. 正式启用

目的：把后继代次升为正式权威，启动使用新 epoch 的正式 `serve`。

前置条件：节点接管已核对。`RECOVERY_RESERVATION_CONFIG` 中需要：

- `restoredIntent`：后继运行凭据；
- `restoredIntentOperator`：可写权威镜像的独立运维连接；
- `restoredKratos`：已审核恢复实例的 HTTPS `endpoint` 和 `caPem`。

配置仍引用旧维护 epoch。依次运行：

```sh
switchyard stage-recovered-writer --config RECOVERY_RESERVATION_CONFIG
switchyard activate-recovered-authority --config RECOVERY_RESERVATION_CONFIG
```

正式 `serve` 使用新 epoch、恢复后的存储和受限运行凭据。结果未知时重试相同命令与配置。

Kratos 与会话的恢复约束（公钥固定 `initialHead.kratosServerKeySha256` / `restoredKratosServerKeySha256`、会话代次绑定、`reset-account-password --replace-retired`）属于身份与账户部分，见 [deployment.md](deployment.md#账户恢复相关)。

证据：[正式恢复启用隔离验证](../../verification/recovery-activation-2026-11-25.json) · [三成员联合恢复隔离验证](../../verification/recovery-quorum-activation-2026-11-25.json)

## 命令速查表

| 顺序 | 阶段 | 命令 | 配置 | 执行者 |
| --- | --- | --- | --- | --- |
| 1 | 进入维护 | `switchyard maintenance` | `OPERATOR_CONFIG` | 运维 |
| 2 | 封存检查点 | `switchyard checkpoint-authority` | `OPERATOR_CONFIG` | 运维 |
| 2 | 封存检查点 | `switchyard checkpoint-identity` | `IDENTITY_RECOVERY_CONFIG` | 运维 |
| 3 | 恢复审核 | `switchyard audit-identity-restore` | `IDENTITY_RECOVERY_CONFIG` | 运维 |
| 3 | 恢复审核 | `switchyard audit-restore` | `RESTORE_CONFIG` | 运维 |
| 3 | 恢复审核 | `switchyard read-restored-release --tenant --resource --work` | `RESTORE_CONFIG` | 运维 |
| 4 | 节点签名水位 | `prepare-node-recovery`、`node-inspect --recovery-id ID --sign-key`、`record-node-recovery --proof`、`confirm-node-recovery` | `RECOVERY_CONFIG`、`NODE_CONFIG` | 运维、节点 |
| 4 | 保留后继代次 | `switchyard reserve-recovered-authority` | `RECOVERY_RESERVATION_CONFIG` | 运维 |
| 5 | 路由恢复证明（混合 v2） | `prepare-route-recovery`、`node-routed-inspect-recovery` 或 `node-opnsense-inspect-recovery`、`record-route-recovery --proof`、`confirm-route-recovery` | `RECOVERY_CONFIG`、阶段节点配置 | 运维、路由节点 |
| 6 | 恢复授权 | `switchyard prepare-recovered-grants` | `RECOVERY_RESERVATION_CONFIG` | 运维 |
| 6 | 恢复授权 | `switchyard stage-recovered-grant-ledger` | `RECOVERY_RESERVATION_CONFIG` | 运维（目标身份库写权限） |
| 6 | 恢复授权 | `switchyard stage-recovered-grant-fences` | `RECOVERY_RESERVATION_CONFIG` | 运维 |
| 7 | 节点接管 | `switchyard prepare-node-takeover` | `OPERATOR_CONFIG` | 运维 |
| 7 | 节点接管 | `switchyard node-stage-takeover --sign-key`（混合 v2：`node-routed-stage-takeover`、`node-opnsense-stage-takeover`） | `NODE_CONFIG` | 节点 |
| 7 | 节点接管 | `switchyard record-node-takeover --receipt`（混合 v2：`record-route-takeover --receipt`） | `RECOVERY_RESERVATION_CONFIG` | 运维 |
| 7 | 节点接管 | `switchyard confirm-node-takeover` | `RECOVERY_RESERVATION_CONFIG` | 运维 |
| 8 | 正式启用 | `switchyard stage-recovered-writer` | `RECOVERY_RESERVATION_CONFIG` | 运维 |
| 8 | 正式启用 | `switchyard activate-recovered-authority` | `RECOVERY_RESERVATION_CONFIG` | 运维 |
