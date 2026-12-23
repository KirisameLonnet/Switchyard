# 原生清单、接口身份确认与角色绑定

[English](../en/inventory-and-binding.md) | 简体中文

本文说明如何从 Linux、OpenWrt、OPNsense 节点采集原生清单，如何通过正式 API 查询清单，如何明确确认接口身份，以及如何在确认的基础上创建、编译、授权并自动安装角色绑定。链接均为仓库内相对路径。

## 1. 原生清单

三类平台各自使用独立的节点采集命令，采集结果经 `grpc.inventory` 的 mTLS 节点 RPC 以签名快照上报。节点不直接写入 etcd。

### 1.1 Linux

使用 `switchyard node-linux-inventory --config PRIVATE_FILE --sign-key SEED_FILE`，单次采集真实接口并上报。

私有 JSON 包含：

- `authority`：现有意图及独立权威连接；
- `scope`：`tenantId`、`nodeId`、`namespaceId`、`ingressPointId`；
- `sourceKey`；
- `receiver`：现有节点回执连接格式；
- `journalDirectory`；
- `collector`：网络 namespace 的 `namespaceDevice`、`namespaceInode`。

部署要求：

1. 先创建节点所属的 `0700` 日志目录；
2. 配置及 32 字节 Ed25519 seed 为本用户所属的私有文件；
3. 证书摘要登记到 `routedReceiptNodes`，公钥登记到独立权威 `routedSigners`，两者使用同一节点作用域；
4. 只读权威凭据覆盖精确 head/epoch 和意图权威镜像。

接口改名保持已证明连续的 ID，删除后同名重建取得新 ID。当前 Linux 内核观察缺少跨启动配置身份，明确返回 uncertain/unmanaged 及可见性 unknown，不能直接用于自动绑定策略或推断出口可达性。

证据：[原生清单通道验证](../../verification/inventory-native-2026-12-01.json)

### 1.2 OpenWrt

适用版本：OpenWrt 25.12.6 x86/64。

- `node-openwrt-inspect --inventory` 只读诊断 UCI/netifd 和内核清单，返回的 `collector` 可用于显式配置当前网络 namespace 范围；
- `node-openwrt-inventory --config PRIVATE_FILE --sign-key SEED_FILE` 沿用上述节点配置和签名发送器，查询来源为 `INVENTORY_SOURCE_KIND_OPENWRT_NETIFD`。

逻辑配置键与内核设备名分开，暂存配置拒绝采集，缺少运行态的配置保持可见并标 unknown。UCI 节名可复用，当前仍返回 uncertain，不自动继承策略。真实虚拟机已完成到双副本的 mTLS 上报、分页读取、删除重建及整机重启续发验证。

证据：[OpenWrt 原生采集](../../verification/openwrt-inventory-native-2026-12-01.json) · [正式联合验收](../../verification/openwrt-inventory-serve-2026-12-01.json)

### 1.3 OPNsense

适用版本：OPNsense 26.1.11_10 / FreeBSD 14.3-RELEASE-p16 的原生根网络域。

- `node-opnsense-inspect --inventory` 诊断；
- `node-opnsense-inventory --config PRIVATE_FILE --sign-key SEED_FILE` 上报，`collector` 显式提供 `{"expectedJailId":0}`，查询来源为 `INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD`。

采集只投影原生接口配置键、设备名和描述，并读取实际地址族、链路及 MTU，不输出配置中的凭据。版本不支持或处于 jail 时拒绝采集。接口槽位可复用，仍标 uncertain；节点私有日志须位于受支持的持久文件系统，UFS 要求已验证的 VirtIO writethrough。正式双副本、实际设备改名、删除重建及整机重启续发已验证。

证据：[OPNsense 清单联合验收](../../verification/opnsense-inventory-serve-2026-12-01.json)

### 1.4 只读建议名称（wg-portal）

节点可在私有配置的 `collector` 中加入可选的只读数据源，为 WireGuard 候选附带建议别名：

```json
"wgPortal": {"baseUrl": "https://wgportal.example", "credentialsFile": "/etc/switchyard/wg-portal.json", "timeout": "3s"}
```

- `baseUrl` 不带 `/api/v1` 后缀；`credentialsFile` 是节点上权限为 `0600`、属于运行用户的私有 JSON：`{"username": "<用户标识>", "apiToken": "<用户 API token>"}`。凭据只在发起请求时从文件读入内存，不写入日志、报告、快照或审计。
- 节点只发送 `GET /api/v1/peer/by-interface/<接口>`（wg-portal REST API v1；产品版本 2.x 的官方 basePath 即为 `/api/v1`，并非 `/api/v2`），使用 HTTP Basic 认证。按 peer 公钥匹配显示名作为建议别名。
- 只解析 `Identifier`（即公钥）和 `DisplayName` 两个字段；`PrivateKey`、`PresharedKey` 等字段即使出现在响应中也不解码、不记录。多个 peer 的显示名冲突或名称非法时，该 key 不给出建议。
- 建议别名只填充尚无原生名称的 WireGuard 候选；内核或原生配置给出的名称优先。登记设备时可直接采用或改写，别名独立保存，不参与任何产品逻辑分支。
- 数据源不可达、超时、返回非 200 或畸形响应时仅缺少建议名称，发现、身份与指纹不变；节点绝不写入 wg-portal 或 WireGuard。

在已接入节点上，把同一对象写入 `route-executor.json` 的 `wgPortal` 字段即可在常驻设备策略采集时生效。

证据：`internal/inventory/wgportal_test.go`、`internal/agent/inventory_wgportal_unix_test.go`（httptest 覆盖正常、不可达、畸形响应与含密钥字段不外泄）。

### 1.5 来源版本 nativeVersion

三类原生采集均把 `nativeVersion` 写入签名快照，正式读取从同一原件返回来源版本；历史观察缺少该字段表示版本未知。

## 2. 清单查询 API

### 2.1 读取单个节点观察

对 `nodeId` 授予独立的 `inventory.get-observation` 后，可用正式客户端分页读取 `/v1/inventory/observation`。

- 必填查询：`tenantId`、`nodeId`、`namespaceId`、`ingressPointId`、`sourceKind=INVENTORY_SOURCE_KIND_LINUX_NETLINK`（其他平台使用上文对应的来源枚举）、`sourceKey`；
- 可选：`pageSize`、`pageToken`。

每页都重新验证授权；快照变化返回 409 并要求重读。

### 2.2 汇总清单

正式客户端可调用 `InventoryService.ListInventory` 或 `GET /v1/inventory` 汇总读取四类清单，必填 `tenantId` 和 `kind`。

| `kind` | 额外必填 | 授权操作 |
| --- | --- | --- |
| `INVENTORY_CATALOG_KIND_NODES` | 无 | `inventory.list-nodes`（对租户 ID 授权） |
| `INVENTORY_CATALOG_KIND_INTERFACES` | `nodeId` | `inventory.list-interfaces` |
| `INVENTORY_CATALOG_KIND_SUBJECTS` | `nodeId` | `inventory.list-subjects` |
| `INVENTORY_CATALOG_KIND_EGRESSES` | 编译资源 `resourceId` | `inventory.list-egresses` |

其他参数：

- 可传 `pageSize` 和 `pageToken`，数据变更后从第一页重读；
- 接口可加 `namespaceId`，角色可加 `ingressPointId`；
- 出口候选保留冻结输入代次及摘要，要求身份确认；其原生引用不能直接当作接口 UUID 或实时可达性。

证据：[汇总清单验证](../../verification/inventory-catalog-2026-12-01.json)

## 3. 接口身份确认

授权汇总清单已提供，资源身份确认提供正式会话/mTLS API、控制台确认交互（见[清单控制台](../../verification/inventory-console-2026-12-01.json)与[交付 B 全量验收](../../verification/delivery-b-full-2026-12-06.json)）及下述运维入口。

### 3.1 正式 API

对 `nodeId` 发布独立的 `commitGrants` 操作 `inventory.confirm-interface` 后，正式客户端可调用 `InventoryService.ConfirmInterfaceIdentity` 或同源 `POST /v1/inventory/interface:confirm`。

请求字段：`tenantId`、`nodeId`、`namespaceId`、`ingressPointId`、`sourceKind`、`sourceKey`、`interfaceId`、`operationId`、`observationSha256` 及 `expectedRevision`（HTTP JSON 使用十进制字符串）。来源枚举与清单读取相同，证明摘要从原观察取得。

认证方式：浏览器使用正式登录会话及同源保护，机器使用 `grpc.inventory` 的专用客户端 CA。返回值是不可变历史结果，当前有效性继续从清单读取。撤权后原操作重试也会拒绝。

证据：[正式确认 API 验证](../../verification/interface-confirmation-api-2026-12-01.json)

### 3.2 授权命令版本 v2

包含新操作时授权命令发布 `switchyard.commit-grants.v2`，保留旧 v1 摘要和语义。升级所有服务副本后再授予新权限；旧版本不能读取 v2 授权。清单读取和策略提交权限分别授予。

### 3.3 运维入口

```sh
switchyard confirm-interface-identity --config AUTHORITY_CONFIG --request CONFIRMATION_FILE
switchyard inspect-interface-identity --config AUTHORITY_CONFIG --reference REFERENCE_FILE
```

`confirm-interface-identity` 的私有请求 JSON 包含 `reference`、`operationId`、`expectedRevision` 和 `observationSha256`。

- `reference` 包含 `scope`（`tenantId`、`nodeId`、`namespaceId`、`ingressPointId`）、`source`（`kind` 为 `linux-netlink`、`openwrt-netifd` 或 `opnsense-configd`，以及 `nativeKey`）及 `interfaceId`；
- 证明摘要取自正式读取的 `observationSha256`，首次修订前置值为 `0`；
- 操作身份由活动权威登记的意图写证书取得。

精确重试返回原记录。`inspect-interface-identity` 用于查看当前是否仍有效；其 `REFERENCE_FILE` 直接保存上述 `reference` 对象。

### 3.4 identityResolution 与确认的语义

汇总接口的 `identityResolution` 单独显示确认状态与来源记录；原生观察保持原始签名及 uncertain/unmanaged 状态。改名保留已确认引用，删除、启动或来源变化后重新确认。同名重建和其他接入点不会继承确认。绑定和出口后续须固定确认修订，确认本身不产生网络安装。

证据：[资源身份确认验证](../../verification/interface-confirmation-2026-12-01.json)

## 4. 角色绑定

角色绑定已提供确定策略版本、确认修订、显式托管范围、原生预览、带 Work/审计的原子提交、自动协调与控制台界面。

证据：[绑定核心验证](../../verification/role-binding-core-2026-12-01.json) · [正式绑定 API 验证](../../verification/role-binding-api-2026-12-01.json) · [绑定自动协调](../../verification/role-binding-coordination-2026-12-01.json) · [常驻绑定节点联合验收](../../verification/role-binding-native-joint-2026-12-01.json) · [晴轨角色绑定](../../verification/console-role-binding-2026-12-01.json)

### 4.1 模型与范围

独立 `RoleBindingService` 当前仅编译 Linux 整接口聚合的 all-block 包；三平台逐客户端路由策略绑定通过设备策略工作台交付（见[交付 B 全量验收](../../verification/delivery-b-full-2026-12-06.json)）。

### 4.2 绑定 API

正式客户端使用 `RoleBindingService`，或 HTTP 接口：

- `GET /v1/role-binding`
- `POST /v1/role-binding:preview`
- `POST /v1/role-binding:submit`

调用约定：

- 机器调用共享 `grpc.release` 的 mTLS 监听；浏览器写入使用同源登录保护。
- 所有请求指定 `tenantId`、`nodeId`、`ingressPointId`、`subjectId`，绑定资源 ID 由服务端派生。
- 对该 ID 授予 `intent.get-current` 读取、`commit-intent` 提交；预览和提交受管配置还需对策略包资源单独授予读取。
- `binding` 包含 `schemaVersion=switchyard.role-binding.v1`、明确的 `managed`，受管时另带固定策略引用及托管范围。
- 创建使用 `createIfAbsent=true`，更新使用 `expectedRevision`；提交增加 `requestId`、`idempotencyKey` 和预览的 `planHash`。
- HTTP 修订为十进制字符串，未知/重复/null 字段拒绝。
- 读取修订 `0` 表示已登记且尚未绑定；提交返回的 Work 和版本不表示已经安装。

完整字段见生成的 [OpenAPI](../../api/openapi.yaml)。

### 4.3 编译输入

绑定的运维编译依据通过现有 `register-compilation-inputs` 登记整接口聚合角色。先升级所有服务和运维程序，再提供可选的 `roleBinding`：

- `schemaVersion=switchyard.role-binding-aggregate-assignment.v1`；
- `subject`：`tenantId`、`nodeId`、`ingressPointId`、`subjectId`；
- 完整 `interface` 引用；
- `confirmationRevision`。

约束：

- `resourceId` 为完整角色规范 JSON 的 `role-binding-` 加 SHA-256；单个 Linux scoped 附件的 `leaseId` 必须与它相同。
- 输入只接受一个原生入口，每个明确地址族以唯一 `/0` 表示整接口；不支持据此声明客户端身份。
- 登记会固定当前角色和接口确认，并保留专用链及聚合入口；确认过期或原生名改变时，新的代次拒绝旧依据。
- 历史精确重试仅表示原登记存在。
- 此入口准备绑定依据，当前普通策略预览和提交不能写绑定资源。

证据：[聚合依据验证](../../verification/role-binding-inputs-2026-12-01.json)

#### 仅移除的后继输入

既有绑定可用 `roleBindingRemovalOnly=true` 登记仅用于移除的后继输入，更新专用链基线时保留原聚合声明、入口及链位置；接口消失时仍需原占用完整。此模式不能首次登记或用于受管绑定，不自动迁移或释放原生租约。解绑制品只清空专用链并恢复原生过滤。

### 4.4 授权与节点执行

Linux 整接口聚合 all-block 绑定使用下列命令签发独立执行许可，再由节点执行：

```sh
switchyard authorize-binding --config AUTHORITY_CONFIG --permit PERMIT_FILE
switchyard node-binding-apply --config NODE_CONFIG --sign-key SEED_FILE
```

节点私有配置包含：

- `authority`；
- 精确 `permit`；
- `nftPath`；
- `lease`：现有 nftables 租约及 namespace device/inode；
- `journalDir`：私有 `0700` 持久目录，与其他原生执行共用。

许可固定 Work、制品与输入，后继须引用已确认前序和精确链基线。输出原签名回执后，运维原子保存回执与角色确认水位：

```sh
switchyard record-binding-receipt --config AUTHORITY_CONFIG --receipt RECEIPT_FILE
```

证据：[绑定节点执行验证](../../verification/role-binding-installation-2026-12-01.json)

### 4.5 自动协调

自动安装在 `serve.bindingCoordinator` 明确列出最多 32 个 `tenantId`、`resourceId`，并通过 `routedReceiptNodes` 登记节点证书与作用域。节点运行：

```sh
switchyard node-binding-watch --config NODE_CONFIG
```

已注册节点在 `receipt` 中使用 `enrollmentDirectory`，可跟随注册证书轮换，见 [Linux 节点](platform-linux.md#node-routed-watch)。

私有配置包含 `authority`、`resourceId`、`signingKey`、`receipt`（现有 mTLS 节点接收端格式）、`nftPath`、`lease` 和 `journalDir`。

- etcd 运行凭据只读自身分配、所引用的绑定发布/输入、已登记角色及自身来源/确认/占用和 writer 镜像；
- 回执经 `grpc.work` 的生成节点 RPC 上报；
- 未知响应和重启使用同一持久原件，过期未确认尝试仅可对相同目标续签；
- 目标推进且首个结果未知时保持等待对账。

证据：[绑定自动协调验证](../../verification/role-binding-coordination-2026-12-01.json)

### 4.6 安装记录

安装记录可查询绑定 Work，分别显示提交、目标、分配、节点确认及原生观察。节点在回执确认后约每 10 秒只读核对专用规则链，签名报告匹配、冲突或未知；匹配样本超过 30 秒显示过期，重复上报不刷新原时间。`receipt-confirmed` 是历史安装确认，原生观察也不证明 Internet 或整个平台健康。

证据：[绑定安装状态与原生观察验证](../../verification/role-binding-health-2026-12-01.json)

### 4.7 Linux all-block 联合验证与限制

Linux 整接口聚合 all-block 绑定已在同一隔离环境联通真实 netlink 采集、接口身份确认、正式会话 API、双 `serve`、只读 etcd 节点及 `node-binding-watch`。双栈实测另一入口保持独立、内网/管理地址豁免、常驻进程重启、外部冲突只报告，以及解绑恢复原生过滤。运行 `internal/integration/orykratos/test_isolated.sh serve-role-binding-native` 可复现此场景。

限制：完整角色管理界面、路由/客户端/跨平台绑定和跨代次恢复继续交付。

证据：[常驻绑定节点联合验收](../../verification/role-binding-native-joint-2026-12-01.json)
