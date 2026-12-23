# OPNsense 节点

[English](../en/platform-opnsense.md) | 简体中文

本文面向运维，说明如何在 OPNsense 节点上使用 Switchyard：只读诊断、受管规则登记与授权、预检、受控安装与签名回执、观察与上报、常驻跟随、后继修订安装，以及整机重启、断电和上游保护的恢复行为。混合 Linux 与 OPNsense 的分阶段发布见 [mixed-routing.md](mixed-routing.md)，控制面的安装与授权见 [deployment.md](deployment.md)，原生清单与角色绑定见 [inventory-and-binding.md](inventory-and-binding.md)，Linux 节点见 [platform-linux.md](platform-linux.md)。

## 支持版本与前置条件

- 验证平台：OPNsense 26.1.11_10 amd64（FreeBSD 14.3，UFS）。
- 节点的 `/conf` 及日志目录必须位于稳定的持久存储。FreeBSD 14.3/UFS 当前支持经内核核对的 VirtIO 写穿磁盘（`writecache_mode=0`；QEMU 配置 `cache=writethrough`），写回或未知存储拓扑会拒绝持久执行。
- 节点已在 Work 的 mTLS 监听侧登记，并有独立权威登记在 `routedSigners` 中的 Ed25519 公钥（用于 `--sign-key`）。
- 需要一条独立于受管 PF 规则的管理路径（见预检一节的 `--management`）。

## 安装原生组件

首次激活要求本地恢复服务持有执行租约。目标来宾需要注册 Switchyard configd 动作和固定脚本，并安装本地恢复服务。

| 文件 | 目标位置 | 用途 |
| --- | --- | --- |
| 交付二进制 | `/usr/local/sbin/switchyard` | 节点命令与恢复服务 |
| [actions_switchyard.conf](../../internal/platform/opnsense/native/actions_switchyard.conf) | 目标来宾 | 注册 Switchyard configd 动作 |
| [scoped_filter.php](../../internal/platform/opnsense/native/scoped_filter.php) | 目标来宾 | 受管规则固定脚本 |
| [switchyard_gateway](../../internal/platform/opnsense/native/switchyard_gateway) | `/usr/local/etc/rc.d/switchyard_gateway` | rc 恢复服务 |
| [switchyard_gateway.rc.conf](../../internal/platform/opnsense/native/switchyard_gateway.rc.conf) | `/etc/rc.conf.d/switchyard_gateway` | 服务配置 |

启动恢复服务：

```sh
service switchyard_gateway start
```

[switchyard_stages](../../deploy/opnsense/switchyard_stages) 是 OPNsense 常驻阶段服务的 rc 脚本，通过 `daemon` 运行 `node-opnsense-follow-stages --config … --sign-key … --management …`；阶段跟随的含义见 [mixed-routing.md](mixed-routing.md)。

## 只读诊断

### 网关与整体状态

```sh
switchyard node-opnsense-inspect --gateway NAME
```

在 OPNsense 26.1.11_10 amd64 上读取 FIB 数量、活动 PF 规则摘要、FRR 版本、DNS 能力、规则视图及原生网关清单。`gatewayListed` 为 `true` 表示清单列出该网关，为 `false` 表示确认缺失；无法读取清单时省略该字段。网关可达性需要独立验证。

证据：[OPNsense 隔离验证](../../verification/opnsense-observation-2026-11-25.json)

### 回程前缀

```sh
switchyard node-opnsense-inspect --return-destination IP
```

读取 FIB-0 当前回程前缀、原生设备和直连网关证据。若没有唯一原生选路或双轮观察不一致，命令拒绝输出。

证据：[双栈回程观察验收](../../verification/mixed-stage-compiler-2026-11-26.json)

### 现有受管规则

```sh
switchyard node-opnsense-inspect --rule UUID --lease ID
```

读取现有受管规则的精确选择器、当前和候选网关以及活动 PF 摘要。规则归属、模型或实际 PF 核对失败时，命令拒绝输出证据。

证据：[受管规则隔离验证](../../verification/opnsense-scoped-observation-2026-11-25.json)

## 租约/规则登记与授权

已核对的原生规则可与双向路径见证一起登记，用 `switchyard.opnsense-scoped.release.v1` 编译既有受管 pass 的网关变更。正式预览、提交及制品查询使用同一份 PlanHash。Work 在收到可信原生回执前显示安装未知。

证据：[IPv4 TCP 编译发布验收](../../verification/opnsense-scoped-release-2026-11-25.json) · [IPv6 UDP 来宾与发布验收](../../verification/opnsense-ipv6-udp-release-2026-11-25.json)

### 授权与领取

```sh
switchyard authorize-opnsense --config FILE --permit FILE
switchyard node-opnsense-plan --config FILE
```

1. 运维用 `authorize-opnsense` 将精确 UUID 租约和当前发布绑定到已登记的节点作用域。
2. 节点用 `node-opnsense-plan` 经作用域 mTLS 权限领取制品，并核对全局 PlanHash。

领取为只读操作，当前安装结果仍为未知。

证据：[正式签发与领取验收](../../verification/opnsense-scoped-assignment-2026-11-25.json)

## 预检

```sh
switchyard node-opnsense-prepare --config FILE
```

使用同一节点配置，比对冻结的原生规则和当前 PF，在原生模型锁中核对本批网关，并以 `pfctl -nf` 检查内存中的候选配置。命令返回绑定发布的预检摘要。安装状态仍取决于实际激活和回执。

证据：[原生候选规则预检](../../verification/opnsense-gateway-preflight-2026-11-25.json) · [正式节点双栈联测](../../verification/opnsense-formal-node-2026-11-25.json)

### 独立管理路径

追加 `--management FILE` 可核对独立管理路径。私有 JSON 字段：

- `device`
- `source`
- `endpoint`
- `tlsName`
- `caPem`
- `peerKeySha256`

提供有效配置时，预检前后从指定源地址实测 TLS 连接，并要求原生路径和对端摘要一致。

证据：[管理路径故障与恢复联测](../../verification/opnsense-management-path-2026-11-25.json)

### 入口规则顺序

追加 `--verify-ingress-rules` 可核对受管主机的活动 PF 规则顺序。每条已授权精确规则必须位于对应主机的默认阻断前，且中间不能有可匹配该来源的放行路径。安装仍需核对已存在的连接状态。

证据：[原生入口规则与持久锁联测](../../verification/opnsense-ingress-boundary-2026-11-25.json)

## 安装与签名回执

### 首次安装

```sh
switchyard node-opnsense-apply --config NODE_CONFIG --management MANAGEMENT_FILE
```

受控首次安装。节点核对正式 Work、网关租约、PF 活动顺序、现存状态和独立管理路径，由 configd 保存本批网关字段，调用 OPNsense 的 `filter reload` 并回读。隔离验证覆盖首次 IPv4 TCP 安装、相同操作重放、重载空操作后的本批恢复，以及原生重载期间杀死节点进程后的串行恢复。

证据：[原生安装验证](../../verification/opnsense-configd-apply-2026-11-25.json)

### 签名回执

在 `node-opnsense-apply` 追加 `--sign-key FILE` 可签名已核对的 PF 与管理路径。`FILE` 为本节点独占的 32 字节 Ed25519 seed，公钥登记在独立权威的 `routedSigners`。运维持久录入回执：

```sh
switchyard record-opnsense-receipt --config OPERATOR_CONFIG --receipt FILE
```

中心核对当前授权、制品与输入代次，同一操作的响应未知时重试原回执。Work 按作用域显示等待、确认或未知。

证据：[原生签名确认验收](../../verification/opnsense-signed-receipt-2026-11-25.json)

### 观察与就绪

```sh
switchyard node-opnsense-observe --config NODE_CONFIG --management MANAGEMENT_FILE
```

在已确认作用域读取当前网关、活动 PF、连接状态和独立管理路径。节点的 mTLS ACL 同时允许读取本操作的回执与本作用域的确认水位。读回保留原安装回执与本地声明。IPv4 TCP 来宾已实测原生 Web UI Apply 之后的读回、无关本地修改和受管对象漂移、许可到期及水位损坏。

证据：[原生 Web UI Apply 验收](../../verification/opnsense-native-apply-webui-2026-11-26.json)

观察入口可追加 `--sign-key FILE` 签署当前状态，运维收录：

```sh
switchyard record-opnsense-readiness --config OPERATOR_CONFIG --observation FILE
```

收录时核对原安装回执、当前发布及输入代次。真实来宾已验证签名收录、原样重试与过期拒绝。

证据：[签名就绪验收](../../verification/opnsense-probe-budget-2026-11-26.json)

### 上报 Work

```sh
switchyard node-opnsense-report --config RECEIVER_FILE --receipt FILE
```

上报安装。将 `--receipt` 换为 `--readiness` 可上报当前签名观察。私有接收端配置字段：

- `address`
- `caPem`
- `clientCertFile`
- `clientKeyFile`
- `tlsServerName`：需要指定 TLS 验证名称时提供。

Work mTLS 监听通过 `routedReceiptNodes` 将客户端证书摘要绑定到精确作用域，再进行独立签名与许可核对。成功 ACK 丢失后，用原签名向另一个正式副本精确重试。

已用 `node-enroll` 注册的节点推荐改配 `enrollmentDirectory`（注册状态目录，如 `/conf/switchyard-node`），删去 `clientCertFile` 和 `clientKeyFile`：证书轮换后自动使用新证书，无需重启。`routedReceiptNodes` 的同一作用域同时接受该节点当前有效的注册证书，轮换后不用改指纹。静态证书文件替换后也会自动重新读取；静态证书剩余不足 48 小时、注册证书剩余不足 12 小时（说明自动轮换一直失败）时记录告警。升级顺序：先升级控制器（需启用 `nodeEnrollment`，且 `routedReceiptNodes` 中有该节点的作用域），再升级节点程序，最后改节点配置；旧节点程序不认识这个字段，会拒绝启动。退役或禁用节点时，同时从 `routedReceiptNodes` 移除它的固定指纹。

证据：[OPNsense 原生 Work mTLS 上报验收](../../verification/opnsense-work-report-2026-11-26.json) · [真实 ACK 丢失与重试验收](../../verification/opnsense-work-ack-loss-2026-11-30.json)

## 常驻服务与持续核对

### 本地恢复服务与执行租约

节点在写入前记录本批对象的精确前后态和确认期限。`switchyard_gateway` 服务可在管理接口失联时从持久记录恢复本批原网关，并保留独立原生编辑。对同一受管对象的冲突修改会保留现场并记录 `conflict`。

证据：[离线恢复与原生并发修改验收](../../verification/opnsense-offline-recovery-2026-11-25.json)

### 常驻跟随节点

```sh
switchyard node-opnsense-follow --config FILE
```

在已运行本地 `switchyard_gateway` 恢复服务的设备上启动常驻节点。私有配置字段：

- `authority`
- `scope`
- `leases`
- `management`
- `signingKey`
- `receipt`：使用相同的 Work mTLS 参数。

只读节点权限覆盖自身的 `opnsense-current`、`opnsense-confirmed`、`opnsense-operations/` 与 `opnsense-receipts/`，以及该作用域领取制品所需的当前发布与依赖记录。节点在上报前持久保存签名原件，进程重启可重试同一回执，中心确认后定期重查原生状态并上报就绪。

首次领取同样需要读取本作用域的 `opnsense-confirmed`。首次许可早于节点启动过期时，协调器可为同一未确认制品续签递增的 fence。无本地日志的节点仅在确认水位不存在且实际原生前态精确匹配时执行。未知水位拒绝签发与领取。

证据：[常驻节点与自动签发验收](../../verification/opnsense-automatic-follow-2026-11-26.json) · [OPNsense 首次许可续签验收](../../verification/opnsense-initial-permit-renewal-2026-11-26.json)

## 后继更新

在同一权威代次安装紧邻的 OPNsense 后继修订：

1. 采集真实当前网关作为新输入。
2. 提交新发布。
3. 后继许可填写上一已确认版本的 `expectedCurrentRevision` 和递增的 `nodeFence`。
4. 节点 ACL 需允许读取前序及当前操作的签名回执与共享确认水位。

相同来宾已通过两次正式发布切换 IPv4 TCP 出口，保留独立原生规则，并从两个副本读取新的确认版本。

证据：[正式后继安装验收](../../verification/opnsense-successor-live-2026-11-26.json)

## 故障与恢复行为

### 整机重启

已确认的 IPv4 TCP 安装通过 OPNsense 整机重启验证：原生启动恢复持久规则和本地恢复服务，正式只读入口继续核对安装及管理路径。

证据：[整机重启验收](../../verification/opnsense-native-reboot-2026-11-26.json)

### 管理路径失联与并发修改

本地恢复服务可在管理接口失联时从持久记录恢复本批原网关；受管对象被外部修改时保留冲突现场，详见上文"本地恢复服务与执行租约"。

### 断电（未签名激活批次）

未签名的入口激活批次通过 QEMU 硬断电后同写层冷启动验收：原生服务在管理失联时恢复本批，受管对象被人工修改时保留冲突，独立 ACL 和真实报文符合预期。准备证明过期后两个 Work 副本显示未知且确认水位保持为零。

证据：[未签名批次断电恢复验收](../../verification/opnsense-unsigned-power-recovery-2026-11-30.json)

### 上游保护与显式恢复

OPNsense 上游已实测依据 Linux 下游的真实签名冲突保护双栈管理流量，保留独立长连接。Linux 修复后仍保持保护，须经正式 Work 显式恢复：

```sh
switchyard node-opnsense-change-guard --config FILE --management FILE --sign-key FILE --action resume
```

证据：[双平台保护与长连接验收](../../verification/mixed-pf-upstream-guard-2026-11-30.json) · [本地签名执行器验证](../../verification/opnsense-route-guard-executor-2026-11-30.json)

## 兼容性与验收证据

各功能的验收记录已按所属小节列出。验证环境为 OPNsense 26.1.11_10 amd64 / FreeBSD 14.3，其他版本和存储拓扑未验证。

## 限制

- 持久存储限于经内核核对的 VirtIO 写穿磁盘；写回或未知拓扑拒绝持久执行。
- 回程编译要求完整双向接入证明及精确 PF 阶段依赖；当前支持精确主机对。
- PF 保护窗口的整机和磁盘故障尚待验收，见 ICSM 任务 `icsm-1349`（`spec/tasks.yaml`）。
- 网关可达性需要独立验证；`node-opnsense-inspect` 的 `gatewayListed` 只表示清单是否列出该网关。
- 读取到的安装状态在收到可信原生回执前一直显示为未知。
