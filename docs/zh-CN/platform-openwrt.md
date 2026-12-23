# OpenWrt 节点

[English](../en/platform-openwrt.md) | 简体中文

本文面向运维，说明如何在 OpenWrt 节点上使用 Switchyard 原生安装入口：只读诊断、fw4 转发租约登记、双栈源阻断、路由程序的预检与安装、签名回执上报、常驻核对以及故障恢复行为。控制面的安装与授权见 [deployment.md](deployment.md)，原生清单与角色绑定见 [inventory-and-binding.md](inventory-and-binding.md)，混合路由编排见 [mixed-routing.md](mixed-routing.md)，Linux 节点见 [platform-linux.md](platform-linux.md)。

## 支持版本与前置条件

- 验证平台：OpenWrt 25.12.6 x86/64。双栈源阻断的编译与正式发布仅支持该版本的指定入口全阻断计划。
- 节点上需已有专用 UCI 挂接。已声明卸载（offload）或活动 flowtable 的设备，`node-openwrt-inspect` 返回 `unsupported-capability`。
- OpenWrt 使用独立的原生安装入口。携带旧版 OpenWrt 能力编码的新编译返回 `unsupported-capability`，历史制品可通过 `explain-plan` 复核。实际 OpenWrt 25.12.6 来宾中的 Linux 写入入口同样拒绝；原生 rpcd 超时实验还观察到同包独立编辑一并被撤销。证据：[OpenWrt 原生能力和回退边界验证](../../verification/openwrt-native-boundary-2026-11-25.json)
- 签名安装需要独立权威为该作用域登记的 Ed25519 种子（`--sign-key`）。
- 启用 DNS 白名单类时，`ApplyDNSClassSink` 优先创建 `dummy` 接口 `swysink`；当宿主内核不支持 `dummy`（返回 `Unknown device type`、`Operation not supported` 或 `Not supported`）时，自动回退创建空桥接（`ip link add swysink type bridge stp_state 0`），因此原生 OpenWrt/ImmortalWrt 无需额外安装 `kmod-dummy`。回读与卸载仅认领 `dummy` 或零从属端口且无 IPv4 地址的空 `bridge`，绝不接管或删除带端口/带地址的外部桥接（如 `br-lan`）。

## 安装原生组件

将二进制安装到 `/usr/sbin/switchyard`，将 [procd 服务](../../internal/platform/openwrt/native/switchyard_fw4)以 `0755` 安装到 `/etc/init.d/switchyard_fw4`，执行 `enable` 和 `start`：

```sh
/etc/init.d/switchyard_fw4 enable
/etc/init.d/switchyard_fw4 start
```

## 只读诊断

### 原生观察

在 OpenWrt 25.12.6 x86/64 上运行 `switchyard node-openwrt-inspect`，可独立读取 UCI 已提交声明、netifd 接口状态、fw4 渲染结果及活动 nftables 表摘要。共享 UCI 待提交修改或两次采样不一致时返回失败。声明和活动摘要可用于判断原生 reload 前后的变化。

证据：[OpenWrt 原生观察验收](../../verification/openwrt-native-observation-2026-11-25.json)

### 转发租约核对

```sh
switchyard node-openwrt-inspect --fw4-lease FILE
```

核对已登记的转发租约。私有 JSON 字段：

- `leaseId`
- `networkInterface`

节点核对 netifd 接口、UCI 命名 include、受保护片段和活动 forward 链首条跳转，分别报告声明和活动链摘要。已声明卸载或活动 flowtable 的设备返回 `unsupported-capability`。

证据：[OpenWrt fw4 租约验收](../../verification/openwrt-native-fw4-lease-2026-11-25.json)

### 路由租约与回程核验

```sh
switchyard node-openwrt-inspect --routed-lease FILE
```

只读核对现有 OpenWrt 专用路由表及下一跳。私有配置字段：

- `forward`：转发租约。
- `egressNetwork`。
- `native`：根网络命名空间、入口/出口、mark/mask、表、两条规则优先级和探测流。
- 每个使用的地址族在 `ipv4` 或 `ipv6` 下提供已提交的 `lookup`、`terminal`、`route` UCI 命名节。

无网关 TUN/点到点出口支持 `default dev tunX`：模型出口填写 `family: "ipv4"` 或 `"ipv6"`，不填有效网关；原生租约的探测流填写 `deviceRoute: true`。普通网关出口继续填写 `gateway`，不填写 `family`。两种方式均要求专用表、终止规则和回程证明。

暂存编辑、内核或声明失配时拒绝输出。输出的 `routingSha256` 可在候选装载前后比较同一份路由证明。

提供 `reply.ipv4` 或 `reply.ipv6` 时，应为每个探测地址族登记入口的直连前缀。命令检查交换探测流的源与目的，从原出口做无标记回程 FIB 查询，要求主表选中原入口且前缀精确吻合。成功的 `replySha256` 也纳入 `pathSha256`，供候选预检复核。此证据覆盖当前路由器的回程选择。

证据：[路由租约原生核验](../../verification/openwrt-routed-lease-2026-12-01.json) · [原生回程核验](../../verification/openwrt-routed-reply-2026-12-01.json) · [原生平台规范](../../spec/modules/linux/design.yaml)

### 已装载程序核对

```sh
switchyard node-openwrt-inspect --routed-program FILE
```

`FILE` 接收预检结果中的 `program` 对象。命令核对已装载的 fw4 声明、两个挂接和活动链的规则顺序及具体表达式。输出的活动链摘要忽略计数器和内核 handle，可在原生重载后比较。隔离镜像已用真实双栈流量验证下一跳选择、原生 ACL 和路由落空阻断。用 `--routed-lease` 查询当前 FIB。

证据：[原生活动链与报文联测](../../verification/openwrt-routed-packets-2026-12-01.json) · [原生平台规范](../../spec/modules/linux/design.yaml)

## 租约/规则登记与授权

### 登记新租约

新租约通过 `node-openwrt-lease-prepare --request FILE` 生成预检过的两个中性 include，私有请求提供 `scope` 和 `lease`。

1. 运行 `--request FILE`，保存生成的提案。
2. 用 `--check-prepared FILE` 在原生 UCI 提交前重新核对基线。
3. 操作者按提案放置片段、提交 UCI 并重载防火墙。
4. 用 `--registered FILE` 核对已激活的挂接、原生规则及顺序，并导出编译能力。

```sh
switchyard node-openwrt-lease-prepare --request FILE
switchyard node-openwrt-lease-prepare --check-prepared FILE
switchyard node-openwrt-lease-prepare --registered FILE
```

证据：[OpenWrt 原生租约登记验收](../../verification/openwrt-fw4-lease-registration-2026-11-26.json)

### 阻断发布与能力记录

OpenWrt 双栈源阻断支持 `switchyard.openwrt-block.release.v1` 编译和正式发布。`switchyard.openwrt-fw4-capabilities.v1` 的 `nodes` 记录提供：

- `nodeId`
- `namespaceId`
- `ownerTenant`
- `systemVersion`
- `target`
- `lease`
- `expected`

仅支持 OpenWrt 25.12.6 x86/64 的指定入口全阻断计划。`explain-plan` 可依据 PlanHash 查询指定入口角色的原生链和规则序号。

预留分类挂接时，在阻断能力中设置 `neutralClassifier: true`，完成阻断发布和签名确认后再登记 `swy_<lease>_pre`。阻断发布包含空分类链，登记挂接保留相同声明摘要。路由预览和提交核对同租约、同策略资源的上一签名确认，提交事务同时比较回执历史。

证据：[OpenWrt 编译及正式领取验收](../../verification/openwrt-fw4-block-release-2026-11-26.json) · [签名基线联测](../../verification/openwrt-routed-predecessor-2026-12-01.json) · [原生平台规范](../../spec/modules/linux/design.yaml)

### 路由发布

OpenWrt 路由发布使用 `switchyard.openwrt-routed-capabilities.v1`。登记以下内容，再通过同一策略资源的预览与提交生成 Work：

- 单个根租约的预检结果。
- 租户和节点范围。
- 已验证出口标识。
- 前一阻断回执摘要。

当前支持默认阻断、一个出口、每地址族至多一组精确主机对。中央 Work 保留上一签名确认，当前目标等待路由回执。

证据：[双控制面发布联测](../../verification/openwrt-routed-release-2026-12-01.json) · [原生平台规范](../../spec/modules/linux/design.yaml)

### 授权与领取

阻断计划：对已发布的 OpenWrt 阻断计划运行 `authorize-block`，在许可内提供发布字段及 `platform: "openwrt-fw4"` 和 `inputGeneration`。节点通过 `switchyard node-openwrt-plan --config FILE` 领取作用域计划，或通过 `switchyard node-openwrt-prepare --config FILE` 在领取后直接做原生预检。配置提供：

- `authority`
- `scope`
- `lease`
- `operationId`

节点证书可读本作用域的 `initial-block`、`initial-block-artifact`、该操作索引、资源当前指针、输入代次及权威镜像。

路由计划：路由 Work 发布后，操作员可用 `authorize-block` 发放 `platform: openwrt-fw4-routed` 的作用域许可。节点用下列命令读取，私有配置应包含对应的 `operationId`、`targetRevision` 和租约。返回许可、该节点所需的计划和已签名前序回执。

```sh
switchyard node-openwrt-plan --routed --config FILE
```

证据：[OpenWrt 编译及正式领取验收](../../verification/openwrt-fw4-block-release-2026-11-26.json) · [节点许可联测](../../verification/openwrt-routed-assignment-2026-12-01.json) · [原生平台规范](../../spec/modules/linux/design.yaml)

## 预检

### 双栈源阻断预检

```sh
switchyard node-openwrt-prepare --plan FILE
```

预检租约上的双栈源阻断。计划字段：

- `schemaVersion`：值为 `switchyard.openwrt-fw4-forward-block.v1`。
- `lease`：同一租约。
- `expected`：冻结的 `l3Device`、`networkSha256`、`firewallSha256`、`definitionsSha256`、`forwardJumpSha256` 和 `activeChainSha256`。
- `sourcePrefixes`：按地址递增的无重叠源前缀。

命令在内存生成 fw4 候选并调用 nftables check，返回候选及前置摘要，保持声明和活动规则不变。

证据：[OpenWrt 双栈原生预检验收](../../verification/openwrt-fw4-block-prepare-2026-11-26.json)

### 路由候选预检

```sh
switchyard node-openwrt-prepare --routed-plan FILE
```

为已登记的 prerouting 和 forward 挂接生成并预检同一份 fw4 候选。输入字段：

- 原 `lease`。
- 观察返回的 `pathSha256`。
- 覆盖每个探测源的 `sources`。

候选只给匹配的源和目的打标，核对出口和下一跳后交还原生防火墙处理，丢弃其余受管源的转发流量。命令返回候选摘要，运行期间不写入规则。

证据：[原生预检联测](../../verification/openwrt-routed-preflight-2026-12-01.json) · [原生平台规范](../../spec/modules/linux/design.yaml)

## 安装与签名回执

### 首次写入（阻断）

```sh
switchyard node-openwrt-apply --config FILE --management MANAGEMENT_FILE
```

执行正式首次写入。管理文件提供独立的 netifd `networkInterface`、`source`、`endpoint`、`tlsName`、`caPem` 和 `peerKeySha256`。节点先保存本批声明前态，再更新租用片段和调用原生 fw4，管理连通和实际活动链均通过后才输出安装结果。

证据：[真实 OpenWrt 原生安装与恢复验收](../../verification/openwrt-fw4-native-apply-2026-11-26.json)

### 路由候选安装

```sh
switchyard node-openwrt-apply --config FILE --management FILE --routed-lease FILE
```

使用上述节点配置、独立管理链路和同一份私有路由租约安装候选。节点先核对已签名前序并写入本地日志，再替换自己的 fw4 声明。成功后复核两个挂接、活动规则、去回程及管理连接，精确重试返回原结果。失败时恢复已签名阻断或报告冲突。

证据：[原生安装与补偿联测](../../verification/openwrt-routed-activation-2026-12-01.json) · [双副本签名回执联测](../../verification/openwrt-routed-receipt-2026-12-01.json) · [原生平台规范](../../spec/modules/linux/design.yaml)

### 签名回执与上报

给安装命令追加 `--sign-key FILE` 可从已核对的原生安装生成签名回执。签名文件为独立权威为该作用域登记的 Ed25519 种子。将命令输出持久保存，再上报 Work：

```sh
switchyard node-openwrt-report --config RECEIVER_FILE --receipt SIGNED_FILE
```

路由安装的回执使用：

```sh
switchyard node-openwrt-report --routed --config FILE --receipt FILE
```

接收端配置字段：

- `address`
- `caPem`
- `clientCertFile`
- `clientKeyFile`
- `tlsServerName`（可选）

Work 通过 `routedReceiptNodes` 绑定客户端证书作用域。Work 在精确签名收录后显示确认，两个副本可确认同一回执的重试。路由回执确认后，可读取签名对应的修订和摘要。

已用 `node-enroll` 注册的节点推荐改配 `enrollmentDirectory`（注册状态目录，如 `/etc/switchyard-node`），删去 `clientCertFile` 和 `clientKeyFile`：证书轮换后自动使用新证书，无需重启。`routedReceiptNodes` 的同一作用域同时接受该节点当前有效的注册证书，轮换后不用改指纹。静态证书文件替换后也会自动重新读取；静态证书剩余不足 48 小时、注册证书剩余不足 12 小时（说明自动轮换一直失败）时记录告警。升级顺序：先升级控制器（需启用 `nodeEnrollment`，且 `routedReceiptNodes` 中有该节点的作用域），再升级节点程序，最后改节点配置；旧节点程序不认识这个字段，会拒绝启动。退役或禁用节点时，同时从 `routedReceiptNodes` 移除它的固定指纹。

证据：[OpenWrt 签名 Work 回执验收](../../verification/openwrt-fw4-work-receipt-2026-11-26.json)

## 常驻服务与持续核对

procd 服务持续核对已确认策略的网桥绑定、受管声明和活动规则。实际网桥被移除时报告未知，改绑或受管声明发生外部修改时报出冲突，恢复原配置后再次核对。

证据：[OpenWrt 设备重建和原生状态验收](../../verification/openwrt-native-fw4-health-2026-11-26.json)

## 后继更新

更新同一 OpenWrt 租约的流程：

1. 保留最近已由 Work 确认的签名回执，执行 `node-openwrt-inspect --fw4-lease FILE` 采集当前原生前置状态。
2. 登记更高输入代次，在该能力节点加入 `previousReceiptSha256`，即原签名回执单行 JSON 去掉末尾换行后的 SHA-256。
3. 更新提供完整的新受管源。删除本租约的阻断规则时提供 `remove: true`，并从清单移除本作用域的受管源。删除后保留中性链和既有 UCI 挂接，流量回到原生规则求值。
4. 按原资源的当前修订预览并提交目标。
5. 后继 `authorize-block` 许可增加 `previousRevision`，固定最近实际确认的修订，同时指定新的 `targetRevision` 和 Work。
6. 节点私有配置增加同一 `targetRevision`，读取原先的作用域操作索引、当前指针、输入围栏及镜像，并将两个安装键替换为 `initial-block-successor/<revision>` 与 `initial-block-successor/<revision>-artifact`。
7. 节点走相同的预检、应用、签名和上报入口。

失败后以本地日志和原生状态为准核对回退，Work 保留上次确认。若相同对象被外部修改，节点保留冲突现场并停止写入，由运维核对本地日志及规则。旧许可随目标或输入推进失效，历史回执仍可重放。

证据：[同租约更新、删除与故障恢复验收](../../verification/openwrt-fw4-successor-2026-12-01.json)

## 故障与恢复行为

- 安装中途失败：节点先保存本批声明前态，procd 使用本地持久记录恢复仍属于该批的片段。路由安装失败时恢复已签名阻断或报告冲突。
- 整机重启：真实 OpenWrt 来宾整机重启后，原生启动加载已确认的声明和 procd 服务。netifd 接口实际 down/up 并重载 fw4 后，双栈阻断声明及挂接仍可核对。未确认批次在新启动代次恢复本批原片段，保留独立 UCI 编辑。证据：[OpenWrt 整机重启和接口循环验收](../../verification/openwrt-fw4-native-reboot-2026-11-26.json)
- 候选已装载、尚未确认时整机重启：procd 恢复了签名前序的声明及活动规则，恢复后的双栈报文和两个 Work 副本均与前序一致。证据：[未确认路由整机重启联测](../../verification/openwrt-routed-reboot-2026-12-01.json)
- 管理 TCP 失联、出口端口下线与 netifd 恢复：原生联测覆盖安装后管理 TCP 失联时的阻断恢复、出口端口下线及 netifd 恢复。既有双栈连接可跨普通 fw4 重载继续收发。专用表与终止规则撤除后，下一跳保护阻断受管连接，独立连接继续走可用主表。证据：[失联、链路与既有连接联测](../../verification/openwrt-routed-lifecycle-2026-12-01.json)
- 外部修改：相同对象被外部修改时，节点保留冲突现场并停止写入。

## 兼容性与验收证据

### 真实报文

两个独立 Linux 端点以实际 TCP 通过签名 OpenWrt 路由器。正式安装后，双栈受管源被丢弃，独立源仍能访问允许服务且继续被原生规则拒绝访问另一个实际服务。来宾计数器确认报文命中受管链。

证据：[OpenWrt 真实双栈报文验收](../../verification/openwrt-fw4-native-packets-2026-11-26.json)

### UCI 与既有连接

真实路由器通过 UCI 提交独立规则，使用原生防火墙服务重载，并由 ubus 和活跃规则核对结果。节点重读同一安装记录，变更前建立的独立双栈 TCP 连接继续通信，受管连接在同一套接字上被阻断。

证据：[OpenWrt UCI 应用与已有连接验收](../../verification/openwrt-uci-native-apply-2026-11-26.json)

### LuCI 共存

附加兼容性验证使用真实 Chromium 登录 LuCI，在 Traffic Rules 修改独立规则并完成 Save & Apply 和确认，检查相同的回读及既有连接行为。

证据：[OpenWrt LuCI 共存与已有连接验证](../../verification/openwrt-luci-native-apply-2026-11-26.json)

## 限制

- 仅验证 OpenWrt 25.12.6 x86/64；阻断计划仅支持指定入口全阻断。
- 路由发布当前仅支持默认阻断、一个出口、每地址族至多一组精确主机对。
- 已声明卸载或活动 flowtable 的设备不受支持（返回 `unsupported-capability`）。
- 回程核验证据只覆盖当前路由器的回程选择。
- Linux 写入入口拒绝 OpenWrt 目标，OpenWrt 须使用本文的原生入口。

### Go DNS 答复门控

已验证的 OpenWrt DNS 策略可在 `DNSResolver.gate` 中登记 `listen`、`upstream`、`protectedUpstream` 和 `forwarders`，随授权候选一起冻结。两种上游均是现有本地递归服务地址；`forwarders` 只允许显式本地聚合转发器，不能用它假装恢复原客户端。源终端仍须在 `ClientNetworks` 和原生分类器中登记。保护地址另有转发链目的集合阻断规则，未命中已授权源角色/出口的流量不能回落默认路由。该 profile 覆盖转发流量；路由器本机发起的业务流量不在其保护范围内。

```sh
switchyard node-openwrt-dns-gate --listen 127.0.0.1:5335
```

节点同时监听 UDP/TCP，实际监听地址必须匹配安装记录。普通域名直接解析，不受策略核验影响。受保护域名在策略正在安装、路由/配置变化或集合读验失败时返回 SERVFAIL；没有安装记录或来源未登记时，所有查询都返回 SERVFAIL。保护域名的 HTTPS/SVCB 查询返回空的成功应答，客户端会改用 A/AAAA；A/AAAA/CNAME 支持地址门控及 TTL 上限。该命令不配置 dnsmasq 转发、不更改现有递归服务、不管理代理进程。正式接管旧门控前需要按授权变更流程配置 DNS 入口并退出旧写入者；不能仅启动此进程就删除 Python 链路。

mosdns 原生绑定依据运行实例核验，可使用 `/usr/local/bin/` 下的自定义程序，支持通过合同校验的 5.3.x 补丁构建。未知主次版本不会静默接受。
