# Linux 节点

[English](../en/platform-linux.md) | 简体中文

本文说明 Linux 节点上的 Switchyard 操作：阻断策略的准备与首次安装、常驻路由节点及其回执、冲突与依赖保护、自动协调、路由与 WireGuard 的只读诊断，以及直连 WireGuard 的发布版本。混合拓扑下的分阶段发布见 [mixed-routing.md](mixed-routing.md)，离线编译见 [intent-analysis.md](intent-analysis.md)，OPNsense 节点见 [platform-opnsense.md](platform-opnsense.md)。

## 概述与前置条件

Linux 节点上，发布到节点的计划由编译器生成，节点命令负责验证原始输出与实际 nftables 状态、安装并回读。节点命令读取私有 JSON 配置（以下以 `NODE_CONFIG` 表示）。

- 角色绑定由 [switchyard-binding.service](../../deploy/systemd/switchyard-binding.service) 运行（`node-binding-watch --config /etc/switchyard/binding.json`），绑定流程见 [inventory-and-binding.md](inventory-and-binding.md)。
- 常驻阶段路由代理的 systemd 单元见 [switchyard-node.service](../../deploy/systemd/switchyard-node.service)，需要 `/etc/switchyard/node.json` 与 `/etc/switchyard/node.seed`。

### 节点准备

Linux 节点可通过 `switchyard node-prepare --config NODE_CONFIG --plan PLAN_JSON` 验证编译器的原始输出以及实际 nftables 挂接。私有配置包含 `nftPath`、预期 `planHash` 和 `lease`，租约字段与[本地隔离示例](../../internal/integration/linux/test_block_isolated.sh)一致。准备操作只检查计划、基础规则集及内核 generation。

证据：[节点准备隔离验证](../../verification/linux-node-preparation-2026-11-25.json)

## 阻断策略安装

### 首次安装

首次 Linux 阻断安装由受保护的 `switchyard authorize-block --config OPERATOR_CONFIG --permit PERMIT_JSON` 固定短期许可。节点用 `switchyard node-apply --config NODE_CONFIG --plan PLAN_JSON` 检查活动权威、安装并回读。

- 节点配置增加只读 `authority`、`operationId` 和独占的私有 `journalDir`。
- 当前每个租户、节点和命名空间只支持一个首次阻断许可。

证据：[授权及崩溃恢复隔离验证](../../verification/linux-node-activation-2026-11-25.json)

### 正式控制面发布的计划

对正式控制面发布的阻断计划，在同一许可内填写 Work 的 `releaseResourceId`、`releaseWorkId`、`targetRevision` 和 `artifactDigest`。节点运行 `switchyard node-apply --config NODE_CONFIG` 从权威取回制品，并返回已回读的 Work ID 和目标版本。

- 节点证书的意图读取权限须覆盖本次许可、操作索引、对应资源的当前指针、精确发布键和活动权威镜像。
- 新版本发布后，旧许可停止激活，已安装数据面保留到后续协调。
- 进入维护后，`switchyard node-inspect --config NODE_CONFIG` 可从精确检查点和封存发布重建本地水位。

证据：[正式发布到隔离内核的验收](../../verification/published-linux-block-2026-11-25.json)

### 外置大制品

外置大制品需要在 `authorize-block` 的运维配置中提供 `releaseObjects`。授权会将单节点的制品和全局 PlanHash 证明与许可一起持久化。节点证书还需读取本作用域的 `initial-block-artifact` 键，接管时在恢复集群读取同一许可和制品键。节点通过 etcd 领用，无需 S3 凭据。

证据：[外置发布的节点领用验证](../../verification/scoped-s3-block-2026-11-25.json)

### 恢复签名公钥与水位

首次签发的 `initialHead.recoverySigners` 可以为每个受管作用域固定 Ed25519 公钥。

- 记录包含 `scope` 中的 `tenantId`、`nodeId`、`namespaceId` 以及无填充 Base64URL 编码的 `ed25519PublicKey`，按编码后的作用域键顺序排列。
- 封存后，用含 `etcd`、`recoveryAuthority` 和 `recoveryId` 的配置运行 `prepare-node-recovery`。更换轮次时附上 `previousRecoveryId`。
- 节点执行 `node-inspect --config NODE_CONFIG --recovery-id ID --sign-key SEED_FILE` 读回并签名，密钥文件为节点独占的 32 字节 Ed25519 seed。
- 运维使用 `record-node-recovery --config RECOVERY_CONFIG --proof PROOF_JSON` 收录回执，再运行 `confirm-node-recovery --config RECOVERY_CONFIG` 核对登记集合。
- 节点额外需要独立权威的当前轮次及自身挑战键读权限。

证据：[签名水位隔离验收](../../verification/node-recovery-signatures-2026-11-25.json)

### 封存后的节点核对

封存检查点留存后，节点用相同配置和计划运行 `switchyard node-inspect --config NODE_CONFIG --plan PLAN_JSON`。节点凭据须能读取该代次的独立检查点、旧意图镜像和本节点的许可记录。命令将检查点、已确认本地日志与当前 nftables 规则核对后输出首次阻断的观察结论。

该记录仅覆盖单机原生核对；中央水位验签与恢复握手见[签名水位隔离验收](../../verification/node-recovery-signatures-2026-11-25.json)、[节点接管隔离验证](../../verification/recovery-node-takeover-2026-11-25.json)及[双平台原生接管验收](../../verification/mixed-native-takeover-2026-12-01.json)。

证据：[节点原生核对记录](../../verification/linux-node-inspection-2026-11-25.json)

## 常驻路由节点

### 路由预检与安装

节点先按 [deployment.md](deployment.md#路由节点授权与-linux-路由安装) 所述由 `authorize-routed` 获得授权并以 `node-routed-plan` 领取原生程序，然后：

```sh
switchyard node-routed-prepare --config NODE_CONFIG   # 检查两条已挂接的 nftables 租用链和实际双栈路径
switchyard node-routed-apply --config NODE_CONFIG     # 安装或更新该节点的路由
```

- 节点配置在领取配置上增加 `nftPath`、`leases.prerouting`、`leases.forwarding` 和 `returnTable`。
- 安装还需要持久、由运行用户拥有且权限为 `0700` 的 `journalDirectory`。
- 后续版本须以前一版已确认的链摘要和递增 fence 签发。切换期间保留同路径且同时满足旧、新防护的地址和端口。
- 恢复旧策略时发布一个新版本。
- 响应未知时对同一制品重试，节点按持久日志和内核读回确认。
- 制品须含下一跳防护；已有旧制品的部署需重新预览和发布。

证据：[Linux 路由预检](../../verification/linux-routed-preflight-2026-11-25.json) · [首次双栈安装](../../verification/linux-routed-install-2026-11-25.json) · [双栈版本切换](../../verification/linux-routed-transition-2026-11-25.json) · [区间变更验收](../../verification/linux-routed-interval-transition-2026-11-25.json)

### 签名回执

首次签发可在 `initialHead.routedSigners` 按编码后的租户、节点和命名空间登记独立 Ed25519 公钥，字段与 `recoverySigners` 一致。

- Linux 节点用 `switchyard node-routed-apply --config NODE_CONFIG --sign-key SEED_FILE` 安装或复核本地结果并输出签名回执。
- 正式 `serve` 可在 `routedReceiptNodes` 配置 `certificateSha256` 和 `scope`（`tenantId`、`nodeId`、`namespaceId`），通过 Work mTLS gRPC 的 `RoutedReceiptService` 收录。
- 运维也可用 `switchyard record-routed-receipt --config OPERATOR_CONFIG --receipt RECEIPT_FILE`。
- 响应丢失后可精确重试。

证据：[隔离签名与收录验收](../../verification/routed-installation-receipts-2026-11-25.json) · [正式 mTLS 收录验收](../../verification/routed-receipt-service-2026-11-25.json)

### node-routed-watch

`switchyard node-routed-watch --config FILE` 启动 Linux 常驻节点。

- 配置复用安装入口的 `authority`、原生 `leases`、`journalDirectory`、`nftPath` 和 `returnTable`。
- 使用 `scope`、`egressLeases` 与 `signingKey` 约束作用域。
- 在 `receipt` 配置正式 Work gRPC 的 `address`、`caPem`、`clientCertFile` 和 `clientKeyFile`。
- 已用 `node-enroll` 注册的节点推荐改配 `enrollmentDirectory`（注册状态目录，如 `/etc/switchyard-node`），删去 `clientCertFile` 和 `clientKeyFile`：证书轮换后自动使用新证书，无需重启。`routedReceiptNodes` 的同一作用域同时接受该节点当前有效的注册证书，轮换后不用改指纹。静态证书文件替换后也会自动重新读取；静态证书剩余不足 48 小时、注册证书剩余不足 12 小时（说明自动轮换一直失败）时记录告警。升级顺序：先升级控制器（需启用 `nodeEnrollment`，且 `routedReceiptNodes` 中有该节点的作用域），再升级节点程序，最后改节点配置；旧节点程序不认识这个字段，会拒绝启动。退役或禁用节点时，同时从 `routedReceiptNodes` 移除它的固定指纹。
- 节点以只读权限发现许可，自动安装并先持久保存签名回执。许可过期后可用原签名核实已收录的历史。
- 由正式接收端确认后，节点输出 `confirmed` 事件。

仓库提供的 [switchyard-node.service](../../deploy/systemd/switchyard-node.service) 以 `node-routed-follow-stages --config /etc/switchyard/node.json --sign-key /etc/switchyard/node.seed` 运行常驻代理，阶段流程见 [mixed-routing.md](mixed-routing.md)。

### 路由器本机流量出口

路由器自身发起的业务流量（境外解析上游、NTP 等）使用独立的 OUTPUT 租约，与转发流量共用同一选择位组：

- 私有配置增加 `localLease`（`table`、`chain`、`hookChain`、`hookPriority`、`leaseId` 与 namespace 设备/inode）和 `localPolicy`：
  - `probeMark`：节点保留的探测 mark，必须是业务策略未使用的值；
  - `underlayPrefixes`：代理客户端服务器的原生静态路由前缀；
  - `classes[]`：每条登记 `id`、地址族、目标前缀、协议、目的端口、可选 `socketOwnerUid`、源端口 `sourcePorts`（须单一 TCP 或 UDP 协议；有源端口时可省略目标前缀）与有序候选 `egresses`（单项即固定出口，直接打 mark，不建选择器组）。
- 候选按有序 egress 元组推导组标识，与转发侧完全一致；切换只更新该组的单个 verdict-map 元素，转发与本机流量同步生效。
- 分类条件仅使用原生可表达的目标地址、传输层端口与套接字属主，不使用主机名、地点或接口显示名。
- 渲染顺序固定：先按 `probeMark` 排除探测流量，再按 `underlayPrefixes` 排除代理 underlay，最后才按登记类分类，因此两者永不被业务策略改道。
- 转发链与本机链互不覆盖：本机安装只写自己的 OUTPUT 链与共享选择位组，测试断言转发链在安装前后逐字节相同。
- OUTPUT 钩子链必须是 `type route hook output`：内核只在 route 型链里因 mark 变化重新选路，filter 型会让本机 mark 全部失效。租约校验报 `ErrLeaseHookType`；钩子链内只有一条 jump 时，安装会在一次 nft 事务中原子替换为 route 型，含其他内容则拒绝且不改动。本机类可带 `excludeDestinations`（目的排除前缀，可为私网段），编译为 `ip daddr != { ... }`。
- 常驻流程在激活记录后安装本机策略，失败时输出 `local-policy-failed` 并附原因。控制器离线重启时，`node-routed-restore-offline` 在重放防护变更后按同一签名激活重装本机规则与已批准选择位。

OpenWrt 使用同一选择位：`RenderOpenWrtPolicy` 在本机策略存在时追加 `swy_<lease>_local` OUTPUT 链，选择位定义仍由转发片段唯一提供；`LocalPolicyMatchesRouting` 拒绝任何与转发发布组不一致的本机选择位。

证据：`internal/integration/linux/test_local_policy_isolated.sh`（本机连接随选择位改走另一候选、探测与 underlay 不受影响、转发链字节不变） · `internal/integration/linux/test_openwrt_local_policy_isolated.sh`（fw4 片段安装、排除项在前、原子切换不改写分类链）。

证据：[节点中断与压缩恢复验收](../../verification/routed-node-watch-2026-11-25.json) · [回执过期后重放验收](../../verification/routed-durable-receipt-2026-11-25.json)

### 控制面离线时的开机自恢复

节点重启后内核中的 nftables 规则会消失。部署 [switchyard-node-restore.service](../../deploy/systemd/switchyard-node-restore.service) 后，每次开机先运行一次 `switchyard node-routed-restore-offline --config /etc/switchyard/node.json --sign-key /etc/switchyard/node.seed`：

- 该单元 `Wants=`/`After=network-online.target`，存在时还排在 `nftables.service` 之后，并以 `Wants=`/`After=` 排在 `switchyard-node.service` 之前；它不 `Requires` 控制面服务，控制面停机不影响节点启动。
- 命令先对权威做有限次超时探测（默认 3 次、每次 5 秒）。权威可达且本机签名公钥与登记一致时输出 `state=online` 并退出，规则安装仍由随后的常驻流程完成。
- 权威仍不可达时，从 `journalDirectory` 读取最后一次已签名确认的入口激活检查点。恢复前核验节点 Ed25519 签名、权威许可中的投影摘要、PlanHash、租户/节点/命名空间、两条原生链租约以及签名回执；只有带签名回执的已确认状态才可恢复，未确认或补偿中的批次拒绝。
- 恢复顺序复用现有安装路径：先由同一制品安装只丢弃受管源的入口保护链，再应用已记录的 DNS 变更，最后用同一 nftables 事务切换分类链与转发防护。保护链安装后、激活完成前，受管源流量被丢弃，未分类流量不会放行。
- 若该激活之后还确认过防护变更（`protect` 或 `resume`），安装完成后再按本地已签名确认的最新变更重放到同一状态：`protect` 重放为该变更记录的仅丢弃分类，`resume` 则本已由激活写入。变更记录、其结果签名、范围与栅栏不符时拒绝并 fail-closed。
- 签名、版本、摘要或节点身份不符时拒绝恢复，在租约转发链安装无条件的受管阻断并保持分类链为空，输出 `state=refused` 和可上报的错误；随后一次恢复只清除这一形状完全一致的阻断。
- 控制面恢复后，`switchyard-node.service` 按原有阶段流程重新发现许可、核对原生状态并回报。针对同一激活的回执或观察事件带 `offlineRestore` 字段，列出 `workId`、`revision`、`planHash` 和本次恢复的链摘要。

手工触发同一流程可运行上述命令；运行前先停止 `switchyard-node.service`，避免与常驻进程争用日志锁。它不会取代常驻对账。基链必须已由节点原生配置创建并挂接，否则恢复与受管阻断都会报告错误。

证据：`internal/integration/linux/test_offline_restore_isolated.sh`（netns 隔离：离线重启恢复、制品篡改拒绝、控制面恢复对账）。

## 冲突与依赖

### 本地冲突

节点持续回读已确认的本地程序。受管链或挂接出现稳定差异时，输出 `conflicted` 并暂停该作用域执行。

1. 使用同一私有配置运行 `switchyard node-routed-observe --config FILE` 可立即核对本机。
2. 停止外部写入并恢复原生状态。
3. 运行 `switchyard node-routed-resume --config FILE`，由节点核对原规则、挂接和路径后解除本地暂停。

证据：[本地冲突与恢复验收](../../verification/linux-routed-local-conflict-2026-11-25.json)

### 向控制面报告签名冲突

常驻节点通过原有 mTLS 回执连接报告签名冲突。控制面撤销受影响节点的就绪证明，拒绝依赖它的新上游许可，并在安装记录中显示冲突原因和最后确认版本。显式恢复后，同一目标也需要新 fence 和原生确认，才恢复准入。

证据：[签名冲突与跨节点准入验收](../../verification/routed-central-conflict-2026-11-25.json)

### dependencyConflictHold

为已有跨节点依赖的 Linux 上游配置 `dependencyConflictHold: true`，并向其只读 etcd 身份授予计划直接或传递依赖的精确 `routed-conflict` 键读取权限。

- 节点证实当前目标的下游签名冲突后，在既有防护链阻断受管源，同时报告 `dependency-held`。
- 控制面断线时保留已有防护状态。
- 下游恢复后，同一目标通过新 fence 及原生回读恢复上游放行。

证据：[已激活上游补偿验收](../../verification/linux-routed-dependency-hold-2026-11-25.json)

### 混合计划的 OPNsense 依赖读权限

混合计划的 Linux 节点还需读获授权 OPNsense 依赖作用域中的 `opnsense-ready/<epoch>`、`opnsense-conflict/<epoch>` 及该活动冲突键下的 `history/` 前缀。

- 权限随依赖作用域和权威代次授予，覆盖尚未写入的键及未来签名历史。
- OPNsense 观察到同一受管规则稳定漂移时签名报告。
- Work 保留已确认修订并显示活动冲突，更新原生就绪后解除冲突。

证据：[OPNsense 原生冲突和混合依赖验收](../../verification/mixed-opnsense-conflict-2026-11-26.json)

### 本地出口健康切换

`switchyard node-egress-switch-watch --config FILE` 依据 icsm-1406 的探测结果在已批准候选内切换选择位。

- 切换模式按策略组配置：`directives` 以组标识为键；未配置的组使用 `defaultMode`（宿舍自动、公司固定）。零值表示未配置，不是策略。
- 手动固定与上限由控制面以签名指令下发（`ClaimEgressSwitchDirective`），节点校验签名、计划版本与组后持久到 journal，重启后读取，新版本下发时失效，解除同样走指令且无需重启。
- `directives`/`pins` 仅作为控制面不可达时的离线应急，被已下发指令覆盖。
- 每次切换与健康变化以签名观察上报；控制面离线时排队补报，控制面明确拒绝的记录移入本地死信并继续。
- 回切冷却从高优先级候选恢复健康的时刻起算；`suspect` 持续超过五分钟只告警并保持当前出口。
- 全部候选不可用时清空该组选择位（受管阻断），不回落默认路由。

### 稳定防护中安装新发布

处于稳定防护的 Linux 节点可直接安装新发布。协调器以最近确认的原始版本为基线，替换该目标未确认的续签。上游在新版下游签名确认及本机切换完成前保持受管源阻断。

证据：[防护中切换新版验收](../../verification/linux-routed-held-upgrade-2026-11-25.json)

### 恢复写入后、确认前中断

如果旧恢复写入后尚未来得及确认，节点会先核对当前原生规则确属旧版本，再重新阻断受管源并切换新版。

证据：[恢复写后中断与新版切换验收](../../verification/linux-routed-restore-supersession-2026-11-25.json)

## 自动协调

正式 `serve` 可在 `routedCoordinator` 列出自动协调的 `tenantId` 和 `resourceId`。它从已发布 Work 恢复目标，按实际签名依赖签发许可。

- 自动操作的只读权限授予各节点自身的 `routed-current` 键和 `routed-operations/` 前缀，并按已授权拓扑授予所需 `routed-ready` 依赖键和资源当前指针。
- 节点回执由 `routedReceiptNodes` 配置的正式接收端收录。

证据：[双副本与串行双节点验收](../../verification/routed-automatic-coordination-2026-11-25.json) · [自动后续版本与回滚验收](../../verification/routed-automatic-versions-2026-11-25.json)

### 上游等待下游回执

同一发布的上游入口须等下游原生回执收录后才可获取有效许可。

- 上游证书按计划增加对应依赖作用域的 `routed-ready` 小摘要键只读权限。
- 下游重新分派会使现有上游许可失效。
- 收到新下游确认后，通过递增上游 fence 重新签发许可。

证据：[两节点串行双栈验收](../../verification/routed-cross-node-dependencies-2026-11-25.json)

## 只读诊断

### 路由核对

`switchyard node-route-inspect --config ROUTE_CONFIG` 只读核对 Linux 节点的可信命名空间、已租用的 RPDB 选表与终止规则以及指定报文的 BIRD 默认下一跳。

- 报文可加 `destinationLast`，令检查覆盖从 `destination` 到该地址的闭区间。
- 区间内更具体的路由、本机目的、多下一跳或读取期间变化会使核验失败。
- 配置格式见[真实双栈样例](../../internal/integration/linux/test_bird_route_isolated.sh)。

证据：[BIRD 原生验证](../../verification/linux-bird-route-2026-11-25.json) · [目的地址范围验收](../../verification/linux-native-route-range-2026-11-25.json)

### WireGuard 核对

`switchyard node-wireguard-inspect --config FILE` 只读核对指定命名空间的内核 WireGuard 接口、MTU、双方公开密钥摘要、本侧观察到的对端 UDP 端点及 AllowedIPs。

- 私有配置提供 `namespaceDevice`、`namespaceInode`、`interface`、`peerPublicKeySha256` 和 `destinations`。
- 指定前缀须完整被该 peer 覆盖，且与其他 peer 不相交。

证据：[真实 WireGuard 双端观察](../../verification/linux-wireguard-observation-2026-11-25.json)

### 路由核对的 WireGuard 固定模式

`node-route-inspect` 可用 `wireGuard` 固定对端公开密钥摘要、`endpoint`、`mtu` 和 `routeProtocol`。该模式核对选表与终止规则，以及每族无网关的精确主机路由。报文仍提供源和目的地址。真实隔离验证包含绑定静态路由、错误网关及撤销路由。

证据：[WireGuard 直连选路与真实转发](../../verification/linux-wireguard-direct-fib-2026-11-25.json)

## 影子运行

影子运行只计算候选并与现网实际路由逐设备比对，不安装任何原生状态。

- `switchyard node-egress-shadow --config FILE` 先把进程写闸门置为影子模式：nftables 批提交、RPDB 租约安装与拆除、fw4 reload、UCI 注册脚本在原生写入原语处直接拒绝，调用方不检查模式也无法写入。
- 每类按 `device`、`source`、`destination` 用节点自身 nftables 规则读出该设备的 mark，再用一次内核路由查找读出实际选中的出口；候选出口不参与读，观测无法自证。
- 出口原生名须能解析为已发布出口；解析不到、规则集对同一设备给出两个 mark、或内核未回报出口时，该类别记 `unknown` 差异，不按匹配处理。
- `report` 与 `table` 分别写出机器可读 JSON 与运维表格，均为私有权限；表格只打印设备、目的类别与出口原生名。
- 比对本身是纯计算：同一原生读数总得到同一报告。
- 批校验（`nft --check`）不经过提交路径，影子运行仍可验证候选而不安装。

证据：[影子写闸门与原生出口观测](../../verification/linux-egress-shadow-2026-12-11.json)

## 主机路由发布版本

### 路由能力编码 v1–v6

`switchyard compile` 按 capabilities 快照的 `schemaVersion` 选择编译器，同样接受 Linux 主机路由的 capabilities 和 inventory 编码（`switchyard.linux-host.release.v1` 至 v6）：

- v1 支持精确主机地址。
- v2 增加 TCP、UDP 和目的端口闭区间。
- v3 支持目的网段。
- v4 支持已归属的源前缀。
- v5 根据明确的冻结状态按顺序选择出口。
- v6 支持冻结路径中的既有下游一对一 SNAT 和精确逆向还原。

节点核对完整地址区间的前向与回程，并检查已跳过出口的原生专用路由表。各版本输出防护与入口分类制品及 PlanHash。

证据：[固定主机路由编译验收](../../verification/linux-host-route-compile-2026-11-25.json) · [传输层路由隔离验收](../../verification/linux-routed-transport-2026-11-25.json) · [目的网段安装验收](../../verification/linux-routed-destination-range-2026-11-25.json) · [源前缀安装验收](../../verification/linux-routed-source-range-2026-11-25.json) · [有序出口验收](../../verification/linux-routed-egress-choice-2026-11-25.json) · [既有下游 SNAT 验收](../../verification/linux-existing-snat-2026-11-25.json)

## 直连 WireGuard 发布版本

### switchyard.linux-host.release.v7

`switchyard.linux-host.release.v7` 将已有直连 WireGuard 的精确主机路由、双端路径见证及本地节点防护纳入同一 PlanHash。

- 真实签名来宾导出冻结输入，两个正式 `serve` 副本发布 Work。
- 同一在线来宾通过双 mTLS 权威领用，以 `node-routed-apply` 激活并签名。
- 中心确认后两个副本均报告已确认修订。
- 验收覆盖实际双栈报文、错误下一跳、前缀撤销及响应丢失后的重试。
- 跨节点故障联测仍待完成。

证据：[WireGuard 原生编译](../../verification/linux-wireguard-compiled-program-2026-11-25.json) · [正式发布与下发](../../verification/linux-wireguard-live-work-2026-11-25.json)

### switchyard.linux-host.release.v8

`switchyard.linux-host.release.v8` 增加直连 WireGuard 的双栈源和目的闭区间。

- 节点快照须明确声明 `wireGuardIntervals`，并提供双端 AllowedIPs、所选无网关前缀和完整回程。
- 正式节点逐包比较实际目的与下一跳，拒绝区间内不一致的 FIB 或 peer 选择。
- 该能力已在 Linux 6.18 签名来宾通过正式 Work 下发及回执验证。

证据：[v8 区间验收](../../verification/linux-wireguard-interval-work-2026-11-25.json)

### 备用出口

直连 WireGuard 支持按声明顺序选择备用出口。

- 发布绑定前序不可用出口的租约、peer 与专用选表，节点确认该表为空后才切换。
- 未知状态拒绝发布，全部已知不可用时阻断受管流量。
- 签名 Linux 来宾已实测通过四次正式发布完成主出口、独立备用、阻断和主出口恢复。

证据：[v8 备用出口验收](../../verification/linux-wireguard-standby-work-2026-11-25.json)

## 故障与恢复行为

- 意图集群或独立恢复集群失去多数派：在同一隔离拓扑中，分别失去二者的多数派时，新许可和操作重放拒绝执行，已安装阻断与其他租户转发持续。多数派恢复后复用原许可操作键核对结果。
- 节点中断：常驻节点先持久保存签名回执；响应丢失后可精确重试，许可过期后可用原签名核实已收录的历史。
- 本地或下游冲突：暂停该作用域执行并报告，外部修改保持冲突，恢复需显式命令、新 fence 和原生确认（见“冲突与依赖”）。
- 控制面断线：已有防护状态保持；重启时由 `switchyard-node-restore.service` 按本地已签名确认的制品恢复规则，见“控制面离线时的开机自恢复”。
- 恢复写入后、确认前中断：先核对原生规则确属旧版本，再重新阻断受管源并切换新版。
- 接管与水位恢复见 [recovery.md](recovery.md)。

证据：[双集群与双栈联测](../../verification/linux-native-quorum-2026-11-25.json)
