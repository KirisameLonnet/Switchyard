# 控制面安装与部署

[English](../en/deployment.md) | 简体中文

本文是控制面的运维指南：前置条件、首次安装、`serve` 配置、登录与会话、账户管理、授权、节点接入、对象库与出口、控制台、编译输入与规则源、大制品发布、原生部署、Helm 部署与升级、可观测性、审计，以及数据库迁移的应用顺序。安装包与平台版本见 [compatibility.md](compatibility.md)；备份、封存与恢复流程见 [recovery.md](recovery.md)；各平台节点安装见 [platform-linux.md](platform-linux.md)、[platform-openwrt.md](platform-openwrt.md) 和 [platform-opnsense.md](platform-opnsense.md)；当前交付范围见 [status.md](status.md)。

## 前置条件

- 从源码构建：Go 1.26 或更新版本、Git；构建 Web 控制台还需要 Node.js 24 和 npm 12。
- 产品身份存储：PostgreSQL，独立于 Kratos 的身份库。
- 本地登录：自托管 Ory Kratos（需要 26.2.0 的原生 `code` 恢复和 `use_continue_with_transitions`，见[账户重置](#账户重置)）。Cloudflare 不属于系统运行的必需依赖。
- 意图集群：etcd（代码依赖 etcd v3.6.17 客户端）；独立恢复权威同样使用 mTLS 连接。
- 容器与部署：[Dockerfile](../../deploy/Dockerfile)、[Helm chart](../../deploy/chart/switchyard/Chart.yaml) 和 [Helm values](../../deploy/chart/switchyard/values.yaml)；部署合同见 [operations 规范](../../spec/modules/operations/design.yaml)。

先按[构建指南](development.md#构建)生成服务程序和 Web 控制台，再执行以下安装步骤。

## 首次安装

按以下顺序执行。步骤 1 至 5 在启动 `serve` 之前完成。

1. 将 [001_bootstrap.sql](../../internal/adapters/postgres/migrations/001_bootstrap.sql) 应用到独立的产品身份存储。同时将 Kratos admin 监听配置为 `unix:/绝对路径/admin.sock`：该目录权限为 `0700`，Kratos 的 `serve.admin.socket.mode` 为十进制 `384`（`0600`）。各初始化进程使用同一产品身份存储和 Kratos 身份库。
2. 准备初始化配置（私有 JSON 文件），必须包含：
   - `adminSocket`：Kratos admin socket 路径；
   - `postgresDSN`：产品身份存储；
   - `requestKeyFile`：密钥文件，内容为随机生成的 32 字节。

   密码通过私有文件或管道交给标准输入。创建首个管理员：

   ```sh
   switchyard init-admin --config BOOTSTRAP_CONFIG --username ADMIN < PASSWORD_FILE
   ```

   本地登录使用自托管 Ory Kratos。PostgreSQL 持久记录初始化完成及封闭状态，`serve` 启动前检查这两项状态。初始化成功后会移除 admin socket 的文件系统入口；若 Kratos 重启重新创建该入口，先运行 `switchyard init-admin --config BOOTSTRAP_CONFIG --seal`，再启动控制面。遇到响应丢失，在账号完成前使用相同的配置和凭据恢复原操作。
   证据：[隔离验证记录](../../verification/admin-bootstrap-2026-11-25.json)
3. 使用私有运维配置签发首个恢复权威代次：

   ```sh
   switchyard provision-authority --config OPERATOR_CONFIG
   ```

   配置中的 `initialHead` 绑定意图集群 ID、服务端公钥摘要及控制器证书摘要。重新签发仍需恢复对账和节点验证，见 [recovery.md](recovery.md)。
4. 发布租户授权快照，见[授权](#授权)：

   ```sh
   switchyard authorize --config OPERATOR_CONFIG --change GRANTS_FILE
   ```

5. 应用其余迁移（顺序见[数据库迁移顺序](#数据库迁移顺序)）。若启用审计 API，先应用 [008_audit_projection.sql](../../internal/adapters/postgres/migrations/008_audit_projection.sql)。
6. 准备 `serve` 配置（见下节），构建镜像并用私有 values 安装：

   ```sh
   docker build -f deploy/Dockerfile -t switchyard:local .
   helm upgrade --install switchyard deploy/chart/switchyard -f PRIVATE_VALUES
   ```

   在私有 values 中配置镜像引用、配置/证书 Secret、独立存储及 bootstrap 持久卷。

## serve 配置要点

`switchyard serve --config FILE` 读取私有配置。本文涉及的配置键如下，完整字段以 [operations 规范](../../spec/modules/operations/design.yaml)和生成的契约为准。

| 配置键 | 含义 |
| --- | --- |
| `etcd` | 意图集群的 mTLS 连接配置。意图集群和独立恢复权威均须使用 mTLS。 |
| `etcdTimeouts` | 可选，覆盖 etcd 写入栅栏、拨号与 keepalive 的毫秒值，用于站内网络，见[两站对等控制面](#两站对等控制面)。 |
| `siteReplication` | 两站部署必填：本站 `siteId`、站间复制监听 `listen`、对端 `peer`（`siteId`、`address`、`serverName`）和对端 CA `peerCaPem`，见[两站对等控制面](#两站对等控制面)。 |
| `accountReplication` | 两站部署：监控账户复制的订阅名 `subscriptions`、周期 `interval` 和各订阅的 `peers`（`peerDsn`、`localDsn`），见[两站账户复制](postgres-replication.md)。DSN 不含口令，用 `passfile=`。 |
| `recoveryAuthority` | 独立权威的地址，以及固定的 `headKey`、`clusterId`、`authorityId` 和 `epoch`。 |
| `bootstrapSocket` | 指向初始化时使用的同一 admin socket 路径。 |
| `postgres.dsn` | 保存初始化状态的产品身份存储。 |
| `postgres.key` | 登录节流使用的 32 字节随机密钥的 Base64 编码；各副本配置相同的值。 |
| `browserOrigin` | 与 Kratos 的公共 base URL 一致。 |
| `ory.whoami` | 指向受信的本机 HTTPS Kratos 监听器。 |
| `ory.principalBinding` | 各副本使用相同的值（应用 004 迁移后）。 |
| `grpc.clientCaPem` | 正式 gRPC 监听共享的专用客户端 CA。 |
| `grpc.inventory` | 清单监听地址；机器调用与节点接入使用其独立 mTLS 监听。 |
| `grpc.release` | 发布监听；对象库与稳定出口的 gRPC 服务挂在此监听。 |
| `grpc.audit` | 可选，审计的 gRPC 查询监听。 |
| `serve.nodeEnrollment` | 启用节点接入向导，见[节点接入](#节点接入)。 |
| `webRoot` | 控制台构建目录的绝对路径，见[控制台](#控制台)。 |
| `releaseObjects` | 可选，大制品使用的 S3 存储，见[大制品发布](#大制品发布)。 |
| `probeListen` | 提供 `/livez`、`/readyz` 和 `/metrics`。 |

### 两站对等控制面

公司与宿舍各运行一套完整控制面：本站意图 etcd 与恢复权威 etcd（各一个成员）、PostgreSQL 18、Kratos 和 `serve`。没有固定主站，也没有第三地仲裁；etcd 不跨站，每套 etcd 只在本站由事务与 CAS 保证写入顺序，站点之间只靠站间复制同步：

- 意图由 `serve` 内的站点复制器经 mTLS gRPC 双向复制（`siteReplication`，规则见 [site-control-plane 规范](../../spec/modules/operations/site-control-plane.yaml)）。对端不可达时 `serve` 不退出：本站写入继续生效并持续记录版本，链路恢复后复制器全量对账。
- 账户由 PostgreSQL 18 原生双向逻辑复制同步，见[两站账户复制](postgres-replication.md)；`accountReplication` 只负责监控与冲突比对，对端不可达时报“中断”，不阻止启动。
- 节点在回执端点配置 `addresses`（本站在前、对端在后）和两站的 `authorityPublicKeys`，任一站可用即可，样例见下表。

etcd 启动参数以 [deploy/etcd/two-site-member.env](../../deploy/etcd/two-site-member.env) 为例（单成员，`initial-cluster` 只列本站成员）。站内往返很短，心跳与选举超时保持 etcd 默认值，不再为站间往返放宽。

`serve` 的 etcd 超时可按部署覆盖，单位为毫秒；缺省值等于此前的固定值，未配置时行为不变。该配置只用于站内 etcd 的写入栅栏与连接：

| `etcdTimeouts` 字段 | 缺省 | 作用 |
| --- | --- | --- |
| `writeMs` | 2000 | 恢复权威读取与栅栏内意图写入的单次上限。 |
| `dialMs` | 3000 | 建立 etcd 连接的上限。 |
| `keepAliveTimeMs` | 6000 | gRPC keepalive 探测间隔。 |
| `keepAliveTimeoutMs` | 1000 | keepalive 应答等待。 |

取值有下界与上界，非法值让 `serve` 在启动时拒绝配置。站内 etcd 磁盘或负载较慢时才需要调大 `writeMs`。

#### 两站配置样例

[deploy/two-site](../../deploy/two-site) 提供每站一份的 `serve` 样例和一份节点样例。占位地址取 `10.20.x`，`REPLACE_` 值需替换，口令只经 `passfile` 引用，不进文件：

| 文件 | 用途 |
| --- | --- |
| [serve-site-a.json](../../deploy/two-site/serve-site-a.json)、[serve-site-b.json](../../deploy/two-site/serve-site-b.json) | 两站的 `serve`。`etcd` 与 `recoveryAuthority.etcd` 只列本站端点；`siteReplication` 互指对端；`accountReplication` 监控 `sub_kratos_from_peer`、`sub_switchyard_from_peer`，行比对的 `peerDsn` 走 `passfile`。 |
| [node-egress-switch.json](../../deploy/two-site/node-egress-switch.json) | 节点（`node-egress-switch-watch`）。`receipt.addresses` 列两站控制面，本站在前；`authorityPublicKeys` 列两站的指令签名公钥，缺一都会拒收那一站签发的指令；`receipt.authorityIds` 与 `addresses` 一一对应，列两站控制面的 authority id；其余字段沿用单站配置。 |

站点标识 `siteId` 是配置值，只在两站之间必须不同；产品不按主机名或地点名分支。两站间的网络通路用现有站间链路，`serve` 不新建隧道；`siteReplication.listen` 和 `peer.address` 只需在该链路上可达。样例由 `cmd/switchyard` 中的测试按真实配置解析器校验。

#### 站点信任记录与节点登记

节点登记在签发站完成，登记事实（节点身份、回执公钥、证书指纹、退役标记）按意图复制到对端；绑定本站 epoch 的封条与许可不复制。对端只有在站点信任记录里列出签发站的 authority id 后，才识别并服务这类节点：

```
switchyard site-trust --config FILE put --site <对端 siteId> --authority <对端 authorityId> [--key <对端指令签名公钥>]...
switchyard site-trust --config FILE list
```

- 记录是意图类对象，在一站写入后复制到另一站；两站各写一条指向对方的记录。`--revoke` 撤销，撤销后对端立即不再服务该站登记的节点。
- 信任对象是 authority id，不含 epoch。对端轮换 epoch 不需要重写记录。
- 对端登记的节点到达本站时，本站写入私有的 `node-rebinds` 封条（绑定本站 authority/epoch，不复制），之后清单、路由阶段、策略执行与原生导入按本站身份服务它。本站 epoch 变化后封条自动重建。
- 证书轮换和节点退役只能在签发站执行；退役产生的禁用标记复制到对端，对端随即拒绝该节点。
- 节点配置 `receipt.authorityIds` 与 `receipt.addresses` 一一对应，`receipt.authorityRegistry` 指向持久化文件。节点对每个 authority 分别记录已接受的最高 epoch/代数，只接受当前连接的控制面所属 authority 的更新产物；切换控制面不清除已安装规则。未列出的 authority 一律拒绝。新 authority 的第一份产物接替另一个 authority 已装的产物时，不再要求与前一份同 epoch/代数，其余校验（签名、范围、谱系、修订与围栏顺序）照旧；高水位只在产物提交后推进。目前覆盖路由阶段（Linux）、角色绑定和 Linux 路由许可；OPNsense、OpenWrt 计划链以及 takeover 链尚未改造。

安全边界：两站是同一信任域。被攻破的一站本来就能复制任意意图，信任记录不增加这一风险，也不能防御它；站点间链路和证书仍须各自保护。

## 登录与会话

`browserOrigin` 与 Kratos 的公共 base URL 一致，`ory.whoami` 指向受信的本机 HTTPS Kratos 监听器。应用身份存储须应用[登录节流迁移](../../internal/adapters/postgres/migrations/002_login_rate_limit.sql)，各副本配置相同的 `postgres.key`。浏览器可在同源提交登录，并通过 `POST /self-service/logout` 撤销当前会话。
证据：[正式入口隔离联测](../../verification/serve-browser-2026-11-25.json)

应用[本地会话迁移](../../internal/adapters/postgres/migrations/004_local_sessions.sql)后，既有登录需要重新验证以取得 Switchyard 会话登记，各副本使用相同的 `ory.principalBinding`。

升级正式会话服务前应用[会话 Cookie 摘要迁移](../../internal/adapters/postgres/migrations/010_session_cookie_proofs.sql)。迁移后的新登录会登记摘要，已有有效会话可继续使用原登记；没有摘要的旧会话仍按原规则处理 Kratos 的 401。

## 账户管理

### 禁用账户

运维人员可通过下列命令禁止账户访问 Switchyard：

```sh
switchyard disable-account --config OPERATOR_CONFIG --identity KRATOS_UUID
```

私有配置包含 `postgresDSN`、`bootstrapSocket` 和 `principalBinding`；用于验证活动代次时还须包含 `etcd` 与 `recoveryAuthority`。
证据：[双副本会话验证](../../verification/local-session-disable-2026-11-25.json)

### 密码更改

应用[密码更改迁移](../../internal/adapters/postgres/migrations/005_password_changes.sql)后，用户可自助改密：

1. 从同源 `GET /self-service/settings/browser` 创建密码流程。
2. 用新密码、CSRF token 和 `method=password` 提交该流程。
3. 成功后使用新密码重新登录。

响应丢失时，在原 Kratos 会话和流程有效期间，同源调用 `POST /self-service/settings/recover?flow=FLOW_ID` 可确认已应用的密码更改。
证据：[密码更改隔离验证](../../verification/local-password-change-2026-11-25.json)

### 账户重置

正式会话服务还需要[密码重置迁移](../../internal/adapters/postgres/migrations/006_password_resets.sql)。持有私有运维配置和恢复 socket 访问权的操作员可重置本地密码：

```sh
switchyard reset-account-password --config OPERATOR_CONFIG --identity KRATOS_UUID --operation OPERATION_UUID < PASSWORD_FILE
```

运维配置在 `disable-account` 配置基础上增加：

- `resetKeyFile`：私有的随机 32 字节密钥文件；
- `recoverySocket`：恢复 socket，使用独立的 `0700` 目录和 `0600` 权限；
- `kratosPublicURL`、`kratosCAPEM`；
- `browserOrigin`。

约束与行为：独立权威须固定活动 Kratos 公钥；管理 socket 与 HTTPS 监听必须连接同一个活动 Kratos 库；Kratos 26.2.0 需要启用原生 `code` 恢复和 `use_continue_with_transitions`。进程中断后使用相同操作 ID 和相同密码重试，原生结果未知期间账户保持关闭。
证据：[正式重置隔离验证](../../verification/local-durable-reset-2026-11-25.json)

### 账户恢复相关

以下内容与身份恢复和后继代次有关，完整恢复流程见 [recovery.md](recovery.md)。

- **Kratos 公钥固定**：为身份恢复配置 `initialHead.identityOrigin` 时，可一并在 `initialHead.kratosServerKeySha256` 固定 Kratos 服务端公钥。后继的私有恢复配置使用 `restoredKratosServerKeySha256`，并由对应证书启动连接已复核身份库的本地 Kratos。后继服务要求公钥固定，所有浏览器及会话请求沿用独立权威的绑定。
  证据：[Kratos 连接隔离验证](../../verification/recovery-kratos-binding-2026-11-25.json)
- **会话与改密流程的代次**：会话和改密流程关联由正式服务绑定到独立权威签发的代次。首代登记可继续读取，后继要求重新登录；未完成的旧改密操作仍需可验证的运维恢复。
  证据：[会话代次隔离验证](../../verification/recovery-session-scope-2026-11-25.json)
- **退役操作的恢复**：应用[退役操作迁移](../../internal/adapters/postgres/migrations/007_retired_password_operations.sql)后，正式会话服务把挂起的普通改密与活动代次绑定。过期或没有原生成功记录时，通过成对身份库恢复并独立启用后继代次，再以 `reset-account-password --replace-retired PREVIOUS_UUID` 指定该账户的已退役操作，同时给出新的操作 ID 和新密码。相同代次或操作不符会保持账户关闭。
  证据：[退役凭据恢复隔离验收](../../verification/local-retired-credential-recovery-2026-11-25.json)

## 授权

应用[授权迁移](../../internal/adapters/postgres/migrations/003_authorization.sql)后，受保护的运维命令可发布租户的精确授权快照：

```sh
switchyard authorize --config OPERATOR_CONFIG --change GRANTS_FILE
```

变更文件包含 `operationId`、`tenantId`、`expectedRevision`、`commitGrants` 和 `readGrants`。初始修订前置值为 `0`。主体、资源和操作逐项授权，空列表可撤销相应权限。发布中断后使用同一操作 ID 和同一内容重试。启用 `switchyard.commit-grants.v2` 前，先升级全部控制面副本。
证据：[授权发布验证](../../verification/authorization-publication-2026-11-25.json)

### gRPC 客户端 CA 与机器客户端

正式 gRPC 监听共享专用客户端 CA，通过 `grpc.clientCaPem` 配置。运维人员用 `mtls:v1:` 加客户端叶证书 DER 的小写 SHA-256 作为授权主体，按租户、资源和操作授予机器客户端所需权限。证书更换时为新摘要发布授权，并撤销旧摘要。浏览器使用独立的 HTTPS 会话入口。
证据：[正式 gRPC 联测](../../verification/serve-grpc-2026-11-25.json)

### 登记未管理角色

使用下列命令显式登记一个未管理角色：

```sh
switchyard register-ingress-subject --config AUTHORITY_CONFIG --subject SUBJECT_FILE
```

私有 JSON 提供 `tenantId`、`nodeId`、`ingressPointId`、`subjectId` 及可选 `alias`。用 `inventory.get-subject` 授权读取该角色 ID；正式 HTTPS 路径为 `/v1/ingress-subject`，查询字段为 `tenantId` 和 `subjectId`。机器调用可在 `grpc.inventory` 启用独立的 mTLS 监听。登记保留稳定 ID 并保持原生流量行为。
证据：[正式角色读取隔离验收](../../verification/ingress-subject-serve-2026-11-26.json)

## 节点接入

节点接入向导由 `serve.nodeEnrollment` 启用：

1. 提供独立节点签发 CA 的 `caCertFile`、`caKeyFile`，以及节点可达的 `inventoryEndpoint`（主机名或 IP 加端口）。
2. 配置 `grpc.inventory` 监听地址。节点 CA 仅加入清单监听器的客户端信任库。
3. 授予管理员租户资源的 `nodes.enroll` 权限；接口与设备数据仍按各自资源授权。
4. 在目标节点安装对应平台的 Switchyard 二进制。仓库未提供节点二进制下载、校验或版本兼容矩阵命令。
5. 从向导复制 `switchyard node-enroll` 命令并在提示时粘贴短期凭据。控制台使用私有 HTTPS CA 时，在命令追加 `--ca-file /绝对路径/controller-ca.pem`。使用一次或多次 `--client-interface NAME` 选择需要采集客户端的本机接口；默认采集接口清单。
6. 节点私钥及证书保存于权限为 `0700` 的 `/etc/switchyard-node` 目录。接入命令提交首次只读清单，之后以本机服务管理器运行 `switchyard node-enrollment-agent` 保持采集并自动轮换证书。

向导仅在收到经过验证的清单后显示接入完成。

各平台的常驻服务与原生文件：

- Linux 的常驻阶段路由与角色绑定服务分别见 [switchyard-node.service](../../deploy/systemd/switchyard-node.service) 和 [switchyard-binding.service](../../deploy/systemd/switchyard-binding.service)。一次性的 [switchyard-node-restore.service](../../deploy/systemd/switchyard-node-restore.service) 在常驻代理之前运行，控制面开机不可达时按本地已确认制品恢复规则。
- OpenWrt 使用 [switchyard_fw4](../../internal/platform/openwrt/native/switchyard_fw4)。
- OPNsense 使用 [switchyard_stages](../../deploy/opnsense/switchyard_stages)、[configd 动作](../../internal/platform/opnsense/native/actions_switchyard.conf)、[受管规则脚本](../../internal/platform/opnsense/native/scoped_filter.php)及 [switchyard_gateway](../../internal/platform/opnsense/native/switchyard_gateway)。

### 路由节点授权与 Linux 路由安装

运维可签发当前路由 Work 的节点授权：

```sh
switchyard authorize-routed --config AUTHORITY_CONFIG --permit PERMIT_FILE
```

授权包含租户、节点和命名空间、目标和期望前置修订、观察代次、PlanHash、制品摘要、原生租约、有效期及独立代次和递增节点 fence。节点以 `switchyard node-routed-plan --config NODE_CONFIG` 通过只读 mTLS 领取本作用域的原生程序与 PlanHash 证明，配置包含 `authority` 及带本地期望的 `request`。冻结观察或目标修订推进会使旧授权失效。领取结果供后续节点协调使用。
证据：[路由节点授权隔离验收](../../verification/routed-node-authorization-2026-11-25.json)

Linux 节点随后使用 `switchyard node-routed-prepare --config NODE_CONFIG` 检查两条已挂接的 nftables 租用链和实际双栈路径，再用 `switchyard node-routed-apply --config NODE_CONFIG` 安装或更新路由。节点配置、持久日志目录要求、版本切换与恢复语义见 [platform-linux.md](platform-linux.md)，混合拓扑见 [mixed-routing.md](mixed-routing.md)。
证据：[Linux 路由预检](../../verification/linux-routed-preflight-2026-11-25.json) · [首次双栈安装](../../verification/linux-routed-install-2026-11-25.json) · [双栈版本切换](../../verification/linux-routed-transition-2026-11-25.json) · [区间变更验收](../../verification/linux-routed-interval-transition-2026-11-25.json)

## 对象库与出口

### 对象库

对象库提供 `GET /v1/object-library`、`POST /v1/object-library:preview` 和 `POST /v1/object-library:submit`，并在现有 `grpc.release` 监听提供生成的 `ObjectLibraryService`。请求明确租户和库 ID，地址组与规则源引用通过独立修订、PlanHash、授权 CAS 和幂等键提交；预览给出逐组变化及仅配置的效果，提交返回 Work。对象变更不安装网络规则。已在真实双副本与两租户验证会话/mTLS、旧预览拒绝、并发及重放。
证据：[对象库核心](../../verification/object-library-core-2026-12-01.json) · [正式对象库 API 验收](../../verification/object-library-api-2026-12-01.json)

首次预览前，运维登记该库的来源代次：

```sh
switchyard register-object-library-sources --config AUTHORITY_CONFIG --sources INPUT_FILE
```

私有输入为 `switchyard.object-library-sources.v1`，包含 `tenantId`、`libraryId`、从 1 开始的 `generation` 及 `sources`（同租户 `switchyard.compile-rule-sources.v2` 快照）；手工地址库也须显式登记空来源列表。同代精确重试不改写，后继须逐代推进；来源更新不替换已提交库的旧引用。完整策略消费及对象界面继续实现。

### 稳定出口

稳定出口提供 `GET /v1/egress-target`、`POST /v1/egress-target:preview` 和 `POST /v1/egress-target:submit`，以及同一 `grpc.release` 上的生成 `EgressTargetService`。出口固定来源资源代次与摘要、已确认接口及确认修订、各地址族候选和租约；PF 保留角色上下文。预览和写入分别需要出口提交权、来源目录读取权和节点观察读取权，更新预览另需出口读取权。名称别名独立保存，原生名称和网关来自已核验来源。已验证双副本、两租户、CAS、重放和撤权；效果仅为保存配置及 Work，完整策略消费与出口界面继续实现。
证据：[稳定出口 API 验证范围](../../verification/egress-target-api-2026-12-01.json)

## 控制台

使用下列命令构建控制台，并将 `serve` 的 `webRoot` 指向构建目录的绝对路径：

```sh
npm --prefix web run build
```

浏览器可在“接入角色”和“节点与接口”按授权范围查询、分页及查看原生属性；接口身份确认先预览依据，响应未知时沿用原操作号重试。失权清除原数据，断线显示上次结果已过期；确认不托管流量。策略包支持读取、阻断规则编辑、预览和意图提交。安装记录按租户、资源和工作 ID 查询提交版本、目标版本、逐节点确认版本和签名观察摘要。完整绑定、对象及审计界面继续开发。
证据：[清单与确认界面验证](../../verification/inventory-console-2026-12-01.json) · [策略操作验收](../../verification/control-console-2026-11-25.json) · [双节点安装记录验收](../../verification/routed-console-installations-2026-11-25.json) · [混合平台冲突显示验收](../../verification/mixed-work-console-2026-11-26.json)

协议字段以 [Protobuf](../../api/switchyard/v1) 和 [OpenAPI](../../api/openapi.yaml) 为准。

## 编译输入与规则源

### 登记编译输入

在私有运维配置下登记纯阻断或固定双栈主机路由发布的编译依据：

```sh
switchyard register-compilation-inputs --config AUTHORITY_CONFIG --inputs SNAPSHOTS
```

配置使用 `etcd` 和 `recoveryAuthority`。输入 JSON 包含 `tenantId`、`resourceId`、从 1 开始的 `generation`、`inventory`、`capabilities` 和 `sources`。每个快照包含 `Kind`、`Version`、小写 SHA-256 `Digest` 和 Base64 `Content`，种类依次为 `inventory`、`capabilities` 和 `sources`。对登记资源，`/v1/intent:preview` 返回提交所需的 `planHash`；已有资源传 `expectedRevision`，创建传 `createIfAbsent`。Work 可核对同事务持久化的计划和制品摘要。
证据：[纯阻断发布隔离验收](../../verification/atomic-release-2026-11-25.json) · [主机路由发布隔离验收](../../verification/routed-host-publication-2026-11-25.json)

### 导入规则源

从配置的租户目录导入 `cidr-list.v1` 普通文件：

```sh
switchyard import-rule-sources --config PRIVATE_FILE
```

私有 JSON 包含 `tenantId`、`version`、绝对目录 `root` 及 `sources` 列表。每个来源填写：

- `sourceId`、`groupId`、`format`；
- `upstreamVersion`、`upstreamSha256`；
- 目录内的相对 `file` 与 `maximumBytes`；
- 可选的 Base64URL 无填充 Ed25519 `signer`、`signature`。

输出的 `snapshot` 用于登记的 `sources`，`addressGroups` 用于候选意图。编译时使用这些组须保留完整成员。任何一项导入失败均返回错误，原登记代次可继续使用。
证据：[本地规则源和实际路由验收](../../verification/linux-routed-ip-source-2026-11-25.json)

### 定时刷新 IP 规则源

已通过 `register-object-library-sources` 登记的来源可以按 HTTPS 定时重新获取。`serve` 配置新增可选的 `ruleSourceRefresh`：

```json
{
  "ruleSourceRefresh": {
    "ruleSourceHosts": ["assets.example.net"],
    "serviceActor": "rule-source-refresh",
    "targets": [
      {"tenantId": "tenant-a", "libraryId": "chnroutes", "sourceId": "chnroutes",
       "url": "https://assets.example.net/chnroutes.txt", "intervalSeconds": 86400, "mode": "manual", "dropPercent": 50}
    ]
  }
}
```

- `ruleSourceHosts` 与 DNS 规则源共用同一 HTTPS 获取器：仅允许这些主机名、仅 HTTPS、重定向不得跨主机，解析结果不得是私网、回环、链路本地或保留地址，响应有大小上限且拒绝压缩炸弹。`url` 中的主机必须在该列表内，且不得带用户名、非 443 端口或片段。
- 刷新只替换已登记来源的内容，不新增来源；`sourceId` 必须已存在于该库的来源快照中，`groupId` 与租户沿用登记值。
- 每次成功获取生成不可变来源代次（来源 URL、`sha256`、前缀数、获取时间），通过与 `register-object-library-sources` 相同的逐代推进写入；同一代次精确重试只读。已提交对象库引用的旧版本不被改写。
- 空下载、格式错误、网络失败、超限以及前缀数比上一版下降超过 `dropPercent`（默认 50，可登记 1–100）时，保留上一版本并记录可告警事件 `switchyard_events_total{component="rule-source-refresh",event="rejected"}`，不改变已发布代次。
- `mode` 为 `auto` 时直接发布新版本并在记录中给出新增/删除前缀数；为 `manual` 时只登记待确认候选并按 `sha256` 等待人工确认。`dropPercent` 与 `intervalSeconds` 按来源配置。
- 发布不止于来源登记：新来源版本通过后由系统执行者先生成引用该版本的对象库新修订，再把声明跟随该库的策略包重新固定到新修订，沿用与人工变更相同的预览、`PlanHash`、授权 CAS 和提交路径。`serviceActor` 即该系统执行者，须持有对象库和每个跟随策略包的 `commit-intent` 提交授权及读取授权；留空则只刷新来源版本，不推进对象库与策略。手动模式的候选确认后走同一条链。
- 策略包通过创建或更新的 `followObjectLibrary` 声明跟随对象库，默认为空即不跟随，保持原有固定修订。跟随策略包重新固定的是已发布内容，操作者保存的草稿不被改写；未跟随的策略包保持原修订。
- 刷新记录中的 `propagation` 给出本次推进的对象库修订、Work ID 以及每个跟随策略包的修订与 Work ID，可用于审计与按修订回滚。链跨越多个独立资源，任一策略包失败即停在未提交的资源：`propagation` 记录已推进的部分，尝试结果记为 `rejected`，失败码为 `propagation`。修复权限或输入后再次刷新会从原来的位置续跑，不会生成第二个对象库修订。
- 回滚是人工变更流程：把被替换的来源版本重新登记为新一代次，再以旧对象库内容和旧策略内容提交新修订即可，修订号只增不减。
- 所有副本均可运行 `serve`；刷新循环通过 etcd 租约去重，只有持有租约的副本获取来源，持有者退出后由其他副本在租约到期后接手。

运维命令：

```sh
switchyard rule-source-refresh-status --config PRIVATE_FILE
switchyard refresh-rule-source --config PRIVATE_FILE
switchyard confirm-rule-source --config PRIVATE_FILE --source TENANT/LIBRARY/SOURCE --sha256 DIGEST
```

`refresh-rule-source` 立即执行一次并输出每个目标的结果、失败码与差异；`confirm-rule-source` 只发布与给定 `sha256` 完全一致的已登记候选。`rule-source-refresh-status` 输出最后尝试与待确认候选。

离线分析与编译命令见 [intent-analysis.md](intent-analysis.md)。

## 大制品发布

大制品发布使用 `serve` 的可选 `releaseObjects`。启用前先升级全部控制面副本，然后：

1. 配置同一个 S3 `endpoint`、`region`、`bucket` 和 `caPem`。
2. 用 `credentialsFile` 指向私有绝对路径。凭据 JSON 包含 `accessKeyId` 和 `secretAccessKey`；临时凭据还需提供 `sessionToken` 和 `expiresAt`。
3. 存储角色需要条件创建和读取权限，删除由独立的回收角色管理。

对象不可验证时，Work 查询和幂等重放返回不可用。S3 进程恢复后可以用原提交内容和幂等键续发。含外置制品的历史在封存与恢复时的 `releaseObjects` 要求见 [recovery.md](recovery.md)。
证据：[S3 崩溃续发验收](../../verification/s3-crash-resume-2026-11-25.json)

## 原生部署

除 Helm 外，控制面可以按主机原生部署。安装包、平台与组件版本矩阵见 [compatibility.md](compatibility.md)。仓库提供 systemd 单元、procd 脚本和配置模板，模板中的 `REPLACE_` 值需要替换：

| 文件 | 用途 |
| --- | --- |
| [deploy/systemd/switchyard-etcd-intent.service](../../deploy/systemd/switchyard-etcd-intent.service) | 意图 etcd 成员。 |
| [deploy/systemd/switchyard-etcd-recovery.service](../../deploy/systemd/switchyard-etcd-recovery.service) | 恢复权威 etcd 成员。 |
| [deploy/systemd/switchyard-backup.service](../../deploy/systemd/switchyard-backup.service)、[.timer](../../deploy/systemd/switchyard-backup.timer) | 两套 etcd 的小时级快照与向对端站点的复制，见[两站互备](backup.md)。 |
| [deploy/systemd/switchyard-pg-backup.service](../../deploy/systemd/switchyard-pg-backup.service)、[.timer](../../deploy/systemd/switchyard-pg-backup.timer)、[deploy/native/usr/sbin/switchyard-pg-backup](../../deploy/native/usr/sbin/switchyard-pg-backup)、[pg-backup.env](../../deploy/native/etc/switchyard/pg-backup.env) | 两个库的 `pg_dump`、向对端复制与保留策略。 |
| [deploy/systemd/drop-in/kratos-after-postgresql.conf](../../deploy/systemd/drop-in/kratos-after-postgresql.conf) | Kratos 排在 PostgreSQL 之后的 drop-in。 |
| [deploy/systemd/switchyard-serve.service](../../deploy/systemd/switchyard-serve.service) | 一体运行的 `serve`。 |
| [deploy/systemd/switchyard-serve-api.service](../../deploy/systemd/switchyard-serve-api.service)、[compiler](../../deploy/systemd/switchyard-serve-compiler.service)、[coordinator](../../deploy/systemd/switchyard-serve-coordinator.service) | 拆分运行的 `serve` 组件。 |
| [deploy/native/etc/switchyard/etcd-intent.yaml](../../deploy/native/etc/switchyard/etcd-intent.yaml)、[etcd-recovery.yaml](../../deploy/native/etc/switchyard/etcd-recovery.yaml) | 两套 etcd 的配置模板。 |
| [deploy/native/etc/switchyard/backup.json](../../deploy/native/etc/switchyard/backup.json) | 备份作业配置模板，只含路径与标签。 |
| [deploy/native/etc/switchyard/serve.json](../../deploy/native/etc/switchyard/serve.json)、[serve-api.json](../../deploy/native/etc/switchyard/serve-api.json)、[serve-compiler.json](../../deploy/native/etc/switchyard/serve-compiler.json)、[serve-coordinator.json](../../deploy/native/etc/switchyard/serve-coordinator.json) | `serve` 配置模板。 |
| [deploy/openwrt/etc/init.d/switchyard](../../deploy/openwrt/etc/init.d/switchyard) | procd 启动脚本。 |
| [deploy/openwrt/etc/config/switchyard](../../deploy/openwrt/etc/config/switchyard) | UCI 配置模板。 |
| [deploy/openwrt/etc/sysupgrade.conf](../../deploy/openwrt/etc/sysupgrade.conf) | 应加入 `/etc/sysupgrade.conf` 的保留项。 |

三种主机的角色：

- 公司 Debian LXC：本站两套 etcd、PostgreSQL 18、Kratos 和 `serve`。
- 宿舍 ImmortalWrt 路由器：同样的四类服务，数据库与 Kratos 都在本机，`serve` 的 `ory.whoami` 指向本机 Kratos。
- 启动顺序两站相同：etcd → PostgreSQL 18 → Kratos → `serve`（站点复制器和账户复制监控都在 `serve` 内）。

### Debian LXC（systemd）

以下步骤在每个 Debian 站点上执行。

1. 创建系统用户和目录：

   ```sh
   useradd --system --home /var/lib/switchyard --shell /usr/sbin/nologin switchyard
   install -d -m 0700 -o switchyard -g switchyard /var/lib/switchyard
   install -d -m 0750 -o root -g switchyard /etc/switchyard
   install -d -m 0750 -o root -g switchyard /etc/switchyard/pki
   ```

2. 安装 etcd 3.6.17，把二进制放在 `/usr/local/bin/etcd`，按 [etcd-intent.yaml](../../deploy/native/etc/switchyard/etcd-intent.yaml) 和 [etcd-recovery.yaml](../../deploy/native/etc/switchyard/etcd-recovery.yaml) 生成 `/etc/switchyard/etcd-intent.yaml` 与 `/etc/switchyard/etcd-recovery.yaml`。两套集群的成员名、`initial-cluster-token`、端口和数据目录必须不同；数据目录由单元里的 `StateDirectory=` 创建，分别为 `/var/lib/switchyard/etcd-intent` 和 `/var/lib/switchyard/etcd-recovery`。证书放在 `/etc/switchyard/pki`。

3. 安装 PostgreSQL 18 和 Kratos 的发行版或官方包，Kratos 的数据库 DSN 指向本机 PostgreSQL。PostgreSQL 参数与两站复制的初始化见[两站账户复制](postgres-replication.md)。把 [kratos-after-postgresql.conf](../../deploy/systemd/drop-in/kratos-after-postgresql.conf) 装成 `kratos.service` 的 drop-in，使 Kratos 排在 PostgreSQL 之后：

   ```sh
   systemctl enable --now postgresql.service
   systemctl enable --now kratos.service
   ```

   单元名以实际包为准。`serve` 的 `postgres.dsn` 指向本机的产品身份存储，口令放在 `passfile` 指向的文件里；Kratos 的 `whoami` 必须是本机回环 HTTPS 监听器，`serve` 只接受 `https://127.0.0.1:PORT` 或 `https://[::1]:PORT`。Kratos admin socket 放在 `/run/switchyard-kratos/admin.sock`，权限按[首次安装](#首次安装)设置。数据库迁移顺序见[数据库迁移顺序](#数据库迁移顺序)。

4. 把 `switchyard` 二进制放到 `/usr/local/sbin/switchyard`，Web 控制台构建产物放到 `/usr/share/switchyard/web`，再按 [serve.json](../../deploy/native/etc/switchyard/serve.json) 生成 `/etc/switchyard/serve.json`。证书、CA、节点签发 CA 和 `postgres.key` 放在 `/etc/switchyard/pki` 或其它绝对路径，文件权限设为 `0600`、属主 `switchyard`。

5. 安装单元并启动。公司 LXC 使用一体模式：

   ```sh
   install -m 0644 deploy/systemd/switchyard-etcd-intent.service \
     deploy/systemd/switchyard-etcd-recovery.service \
     deploy/systemd/switchyard-serve.service /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now switchyard-etcd-intent.service \
     switchyard-etcd-recovery.service
   systemctl enable --now postgresql.service
   systemctl enable --now kratos.service
   systemctl enable --now switchyard-serve.service
   ```

   拆分运行时改用 `switchyard-serve-api.service`、`switchyard-serve-coordinator.service` 和 `switchyard-serve-compiler.service`，并分别生成 `serve-api.json`、`serve-coordinator.json`、`serve-compiler.json`。一体单元与 API、协调单元互斥（`Conflicts=`），不要同时启用；编译单元可以和一体系或拆分体系并存。`serve` 配置里的 `compiler.endpoint` 必须指向实际运行的编译单元。

6. 检查单元语法和状态：

   ```sh
   systemd-analyze verify /etc/systemd/system/switchyard-*.service
   systemctl --failed
   curl -fsS http://127.0.0.1:9090/readyz
   ```

### 宿舍 ImmortalWrt（procd）

1. 安装 `switchyard` 与 `etcd` 二进制到 `/usr/sbin`，把 [init.d/switchyard](../../deploy/openwrt/etc/init.d/switchyard) 放到 `/etc/init.d/switchyard` 并设为 `0755`，把 [config/switchyard](../../deploy/openwrt/etc/config/switchyard) 放到 `/etc/config/switchyard`。

2. 生成 `/etc/switchyard/etcd-intent.yaml`、`/etc/switchyard/etcd-recovery.yaml` 和 `/etc/switchyard/serve.json`。etcd 使用 `--config-file` 时忽略其它命令行参数，数据目录只由 YAML 决定，新部署**必须**在两份 YAML 中写 `data-dir`：

   - `data-dir: /srv/switchyard/etcd-intent`
   - `data-dir: /srv/switchyard/etcd-recovery`

   配置模板中的 `/var/lib/switchyard/...` 是 systemd 部署的路径，OpenWrt 的 `/var` 在内存中，重启即丢，必须改掉。YAML 没有 `data-dir` 时数据落在 `/<name>.etcd`（`<name>` 为 YAML 的成员名），脚本照常启动并在 `logread -e switchyard` 中告警；`data-dir` 指向的目录没有数据而 `/<name>.etcd` 有数据时，脚本拒绝启动该实例，按[迁移 etcd 数据目录](#迁移-openwrt-的-etcd-数据目录)处理。UCI `main` 段的 `data_dir` 不决定 etcd 数据位置。运行态目录 `/var/run/switchyard` 和日志目录 `/var/log/switchyard` 每次开机重建。`nodeEnrollment.inventoryEndpoint` 填节点能到达的清单监听地址：wrtdorm 本机节点用 `127.0.0.1:8448`，其它节点用路由器在接入网中的地址。

3. 宿舍运行本机 PostgreSQL 18 和 Kratos。PostgreSQL 18 在 musl 上的获取与安装见[下节](#wrtdorm-上的-postgresql-18)。把官方 Kratos 二进制与 `kratos.yml` 放到持久目录，数据库 DSN 指向本机 PostgreSQL，HTTPS 监听器绑定 `127.0.0.1:4433` 或 `[::1]:4433`，admin socket 放在 `/run/switchyard-kratos/admin.sock`。`serve.json` 的 `ory.whoami` 使用该本机地址，`ory.caPem` 信任 Kratos 证书。UCI 的 `config dependency 'postgres'` 与 `'kratos'` 把两者交给同一个 procd 服务，设 `enabled '1'`、`command` 与 `user` 后按 etcd → PostgreSQL → Kratos → `serve` 的顺序启动；也可由其它方式管理，`serve` 在它们未就绪时重试。

4. 把保留项加入 `/etc/sysupgrade.conf`。可以直接追加 [sysupgrade.conf](../../deploy/openwrt/etc/sysupgrade.conf) 的内容：

   ```
   /etc/config/switchyard
   /etc/switchyard/
   /etc/init.d/switchyard
   /usr/sbin/switchyard
   /usr/sbin/etcd
   /srv/switchyard/
   ```

   这样固件升级后配置、证书、二进制和 etcd 数据仍在。升级前仍需按[路由器固件升级流程](../../spec/modules/operations/site-control-plane.yaml)在复刻环境验证新版本。

5. 启用并启动：

   ```sh
   /etc/init.d/switchyard enable
   /etc/init.d/switchyard start
   logread -e switchyard
   ```

   procd 按 `etcd-intent`、`etcd-recovery`、`postgres`、`kratos`、`serve` 的顺序启动实例（procd 不等待前一个就绪），任一进程退出后无限重启（`respawn ... 0`）。修改 `/etc/config/switchyard` 会触发 reload。若路由器自己运行编译进程，把 UCI 中 `config serve 'compiler'` 的 `enabled` 设为 `1` 并生成 `serve-compiler.json`；否则把 `serve.json` 的 `compiler.endpoint` 指向公司可达的编译监听。

6. 检查语法（安装 shellcheck 时）：

   ```sh
   shellcheck /etc/init.d/switchyard
   sh -n /etc/init.d/switchyard
   ```

#### 迁移 OpenWrt 的 etcd 数据目录

用于数据仍在 `/<name>.etcd` 的已有部署。该位置不在 `sysupgrade.conf` 中，固件升级前应先迁移。两套 etcd 分别执行；以下以意图库为例，`NAME` 为 YAML 中的 `name`，恢复库改用自己的端点、证书和目录。迁移期间本站控制面停机。

1. 服务运行时做快照并记录 revision，快照放到不同于两个数据目录的位置：

   ```sh
   etcdctl --endpoints=ENDPOINTS --cacert=CA --cert=CERT --key=KEY snapshot save /srv/switchyard/before-move-intent.db
   etcdctl --endpoints=ENDPOINTS --cacert=CA --cert=CERT --key=KEY endpoint status -w fields
   ```

2. 停服务并备份 YAML：

   ```sh
   /etc/init.d/switchyard stop
   pidof etcd   # 应无输出
   cp -p /etc/switchyard/etcd-intent.yaml /etc/switchyard/etcd-intent.yaml.before-move
   ```

3. 移动目录。旧脚本可能已建了空的目标目录，必须先删掉，否则 `mv` 会把数据放进它的子目录；`rmdir` 因目录非空而失败时停下来查明内容，不要强删。确认 `/srv/switchyard` 所在文件系统空间足够。

   ```sh
   [ ! -e /srv/switchyard/etcd-intent ] || rmdir /srv/switchyard/etcd-intent
   mkdir -p /srv/switchyard
   mv /NAME.etcd /srv/switchyard/etcd-intent
   ```

4. 在 YAML 中加入 `data-dir: /srv/switchyard/etcd-intent`（已有 `data-dir` 则改它），然后启动：

   ```sh
   /etc/init.d/switchyard start
   logread -e switchyard
   ```

5. 用第 1 步的 `endpoint status -w fields` 和 `member list` 核对：成员 ID 不变，`Revision` 不小于记录值。`Revision` 很小或为 1 说明启动了空库，立即回退。

回退：`/etc/init.d/switchyard stop`，执行 `mv /srv/switchyard/etcd-intent /NAME.etcd`，用备份恢复 YAML，再启动并核对 revision。原目录损坏时，按[两站互备](backup.md#从快照恢复一站并重新加入站间复制)用第 1 步的快照恢复。

#### 单站一体机模板（OpenWrt）

Switchyard 本身保留完整的两站复制能力（见上文“两站对等控制面”）。当某台 OpenWrt / ImmortalWrt 路由器以单站全控方式独立运行（控制面、两套 etcd、PostgreSQL 18、Kratos 与节点 agent 同机）时，可直接基于 [deploy/openwrt/examples](../../deploy/openwrt/examples) 中的模板生成私有配置：

- [serve-single-site.json](../../deploy/openwrt/examples/serve-single-site.json)：省略 `siteReplication`、`accountReplication` 与远程 `compiler`，`ory.whoami` 指向本机回环；`grpc.*` 绑定 `0.0.0.0:8444..8448`（须配合防火墙仅放行本机与受管 LAN），`nodeEnrollment.inventoryEndpoint` 填节点可达地址（例如 `wrtdorm` 的 LAN 地址，便于本机及下游受管 OPNsense 等节点接入）。
- [backup-local.json](../../deploy/openwrt/examples/backup-local.json) 与 [pg-backup-local.env](../../deploy/openwrt/examples/pg-backup-local.env)：备份落在持久目录 `/srv/switchyard/backup/`（避免 tmpfs `/var` 重启丢失），不配置对端复制。
- [egress-switch-openwrt.json](../../deploy/openwrt/examples/egress-switch-openwrt.json)：启用 `openWrtPolicy: true`，直接读取 `/etc/switchyard/fw4-journal/policy.json` 并驱动 `table inet fw4` 内的选择器；配合 `switchyard-node` 包新增的可选 procd 服务 `switchyard_dns_gate`（`START=24`，开机重建 DNS 兜底 sink）与 `switchyard_egress_switch`（`START=96`，接续 `switchyard` 启动出口探测与自动切换），通过 `/etc/config/switchyard-node` 启用。
- 启用 OpenWrt DNS 白名单类时，`ApplyDNSClassSink` 优先创建 `dummy` 接口 `swysink`；若宿主不支持 `dummy`，自动回退创建空桥接（`ip link add swysink type bridge stp_state 0`），原生 OpenWrt/ImmortalWrt 无需额外安装 `kmod-dummy`。仅无从属端口且无 IPv4 地址的空 `bridge` 会被视为 Switchyard 自有 sink，外部桥接不会被接管或删除。

`deploy/openwrt/etc/sysupgrade.conf` 已包含 `/usr/sbin/kratos`、`/usr/share/switchyard/web/`、`/etc/init.d/switchyard_fw4`、`switchyard_dns_gate`、`switchyard_egress_switch`、`/etc/config/switchyard-node` 与 `/etc/switchyard-node/`。

下游受管 OPNsense 接入说明：

- 只读 `switchyard node-inventory-inspect` / `node-opnsense-inventory` 与 `switchyard node-egress-shadow` 可直接经可达地址运行或上报；当 OPNsense 关闭 WireGuard 与 Outbound NAT、以透明三层转发接入 `wrtdorm` 后方时，PF 影子按路由表默认网关求值，受管策略支持规范 CIDR 源网段（如 `192.168.10.0/24`）。
- 受管 PF 策略写入仍遵循 `icsm-101` 的独立管理路径约束：OPNsense 管理网卡不得与入口或候选出口共用，PVE 虚拟机须通过独立管理 vNIC/VLAN 接入 `wrtdorm` 控制面。
- `wrtdorm` 侧编译与原生预检须将未 NAT 的下游子网（如 `192.168.10.0/24`）纳入 `InternalDestinations`，并在 `OpenWrtReplyPrefixes` 中声明对应的经下一跳回程（`ipv4Gateway` 与 `ipv4GatewayPrefix`）。

### wrtdorm 上的 PostgreSQL 18

wrtdorm 是 ImmortalWrt 24.10.4（musl，x86_64）。方案已在**复刻来宾机**（QEMU，官方 ImmortalWrt 24.10.4 x86-64 ext4 镜像，2 vCPU、512 MB）上验证，**没有在 wrtdorm 真机上验证**，也没有覆盖 Celeron 的真实性能与内存预算。

选择：直接使用 Alpine Linux v3.23 官方仓库的 `postgresql18` 与 `postgresql18-client`（18.7-r0，musl 原生），不做 SDK 交叉编译。理由：ImmortalWrt 24.10 的 packages 源只有 15.x，两站复制依赖 PostgreSQL 18 的 `confl_*` 统计与 `origin = none`；主线 `libs/postgresql` 是 19.0，套到 24.10 SDK 需要自行适配补丁与 `configure`，构建重且没有验证；Alpine 包与 OpenWrt 同为 musl 1.2.5，并带 `pg_dump`、`pg_restore`。代价是依赖库（OpenSSL 3.5、ICU、libxml2 等）随包固定，安全更新要重新打包。不要把 glibc 构建的 PostgreSQL 拷到 wrtdorm（无法运行），也不要用 zonky 二进制（没有 `pg_dump`/`pg_restore`）。

获取与校验（[deploy/openwrt/postgres18/](../../deploy/openwrt/postgres18/)）：

- `build.sh` 在 Alpine 容器里用 `apk` 从 `dl-cdn.alpinelinux.org/alpine/v3.23` 安装两个包，`apk` 用 Alpine 签名密钥校验索引；随后把 26 个已装包的名称、版本与包校验和逐个与 [apk-pins.txt](../../deploy/openwrt/postgres18/apk-pins.txt) 比对，不一致即失败。
- 产物是一个 tarball（约 15 MB，展开约 36 MB，不入库）：程序（`postgres`、`initdb`、`pg_ctl`、`psql`、`pg_dump`、`pg_dumpall`、`pg_restore` 等）保持 Alpine 编译时写死的路径 `/usr/libexec/postgresql18/`（平铺，无 `bin`）、`/usr/share/postgresql18/`、`/usr/lib/postgresql18/`；依赖库放在 `/usr/lib/swy-postgresql18/`，所有 ELF 的 RPATH 指向这里，不遮蔽系统库；musl 用设备自带的。同一份输入两次构建的 SHA-256 相同，记录在 [tarball.sha256](../../deploy/openwrt/postgres18/tarball.sha256)。升级时用 `PINS=update` 重新生成并审阅差异。
- `install.sh` 在设备上展开 tarball（可校验摘要）、建 `postgres` 用户、用 `initdb`（UTF8、`C.UTF-8` builtin locale、本地 trust、TCP `scram-sha-256`）初始化数据目录，并写入 `switchyard.conf`（`wal_level = logical`、`track_commit_timestamp = on` 及复制槽位参数，见 [postgresql-replication.conf](../../deploy/postgres/two-site/postgresql-replication.conf)）。

数据目录是 `/srv/switchyard-postgres/data`，**不在** `/srv/switchyard` 下：后者由 procd 脚本设为 `0700 root`，`postgres` 用户进不去。上一级可以是独立分区的挂载点（`initdb` 不接受直接用挂载点）。UCI 的 `dependency 'postgres'` 段提供 `runtime_dir`，procd 脚本每次开机重建 socket 目录 `/var/run/switchyard-postgres` 并交给 `postgres`。以上目录写入 [sysupgrade.conf](../../deploy/openwrt/etc/sysupgrade.conf)。`sysupgrade` 的备份归档会包含数据目录，数据较大时应放在不参与 sysupgrade 备份的独立分区，并在升级前停库；这一点未专门演练。

启用：

```sh
sh install.sh switchyard-postgresql18-18.7-r0-x86_64-musl.tar.gz tarball.sha256
uci set switchyard.postgres.enabled=1 && uci commit switchyard
/etc/init.d/switchyard enable && /etc/init.d/switchyard restart
```

复刻环境验证结果（2026-12-17，来宾机 ImmortalWrt 24.10.4，内核 6.6.110；公司站为宿主机上的 PostgreSQL 18.7 glibc 实例）：

| 项目 | 结果 |
| --- | --- |
| `select version()` | `PostgreSQL 18.7 on x86_64-alpine-linux-musl`，所有 ELF 的依赖都在 `/usr/lib/swy-postgresql18` 或 musl |
| initdb 与 procd 启动 | 通过；`postgres` 用户经 `procd_set_param user` 运行 |
| 开机自启 | `reboot` 后无需人工操作，独立数据盘由 fstab 先挂载，PostgreSQL 随后自动运行，订阅恢复 |
| `wal_level`、`track_commit_timestamp` | 重启前后均为 `logical`、`on` |
| sysupgrade 保留 | `sysupgrade -l` 列出数据目录；程序目录由 sysupgrade.conf 保留。**未实际执行 sysupgrade** |
| 双向逻辑复制 | 用仓库的 `00-role.sql`、`20-publication-*.sql`、`30-subscribe.sql` 建立 kratos、switchyard 两库双向订阅；两站互写（含 `local_accounts` 与 Kratos `identities`）均对端可见 |
| 同主键冲突 | 两站在订阅停用时各插入同一主键，启用后两站 `pg_stat_subscription_stats` 均为 `apply_error_count = 2`、`confl_insert_exists = 2` |
| 备份 | `switchyard-pg-backup`（busybox sh）对 kratos、switchyard 各生成 `pg_dump -Fc`，`pg_restore --list` 成功（22 与 28 个表项），`sha256sum -c` 通过，指标文件写出 |
| 资源 | 空闲时整机已用内存约 60 MB（含系统与 3 个 io worker，`shared_buffers = 64MB`）；程序加库约 36 MB 磁盘 |

验证网络：来宾机用 QEMU 用户态网络，只有 `192.168.1.0/24`，没有默认路由，访问不到外网；来宾机经网关地址 `192.168.1.2` 访问宿主机回环上的公司站，宿主机经端口转发访问来宾机。

未覆盖：wrtdorm 真机（Celeron 性能、真实内存与闪存预算）；真实 `sysupgrade` 后的保留；对端停机后的续传与重启期间的复制（`verify-two-site.sh` 在宿主机覆盖过该逻辑，来宾机未重复）；TLS 复制连接；Kratos 真实表结构（用的是最小替身）；长时间运行。

### 路由器固件升级

路由器固件升级不得直接在生产设备上试。先按 [compatibility.md](compatibility.md#固件升级与回退) 的复刻验证步骤确认同一镜像；通过后更新代码中的支持列表和兼容表，再执行 `sysupgrade`。升级前确认对端站点的控制面在线（本站升级期间对端继续服务，不要两站同时升级）、备份配置与本站两套 etcd 快照、核对 [sysupgrade.conf](../../deploy/openwrt/etc/sysupgrade.conf) 的保留项；升级后检查 etcd 成员 ID 与数据目录，陈旧数据按文档移除并重加。OPNsense 使用 `opnsense-update`，步骤见同一章节。

### 启动顺序与依赖重试

systemd 单元通过 `After=` 和 `Wants=` 表达顺序：etcd 在 `serve` 之前，公司 LXC 的 `serve` 在 `postgresql.service` 与 `kratos.service` 之后；PostgreSQL 和 Kratos 由发行版或官方包管理，本仓库只提供依赖与顺序（etcd 单元 `Before=postgresql.service kratos.service`，Kratos 通过 drop-in 排在 PostgreSQL 之后），不提供它们的单元。procd 脚本在同一服务内按 etcd、PostgreSQL、Kratos、`serve` 的顺序启动实例。

`serve` 启动时会等待 etcd、PostgreSQL 连接和 Kratos 回环监听器，每个本站依赖最多重试 5 分钟（每 2 秒一次，单次探测 10 秒），依赖晚启动时不需要人工重启。对端站点不属于启动依赖：站点复制器的对端连接是惰性重连，对端未就绪或站间链路中断时 `serve` 正常启动并持续重试；账户复制监控的对端连接同样惰性建立，不可达时报“中断”而不退出。超过窗口后进程退出，systemd 的 `Restart=always` 和 procd 的 `respawn` 会再次启动并继续重试。配置解析、TLS 文件缺失等确定性错误不会因为重试而消失，日志中会给出具体依赖和错误。

整机重启后逐项确认：

```sh
systemctl --failed
journalctl -u switchyard-etcd-intent -u switchyard-etcd-recovery -u switchyard-serve -b
```

```sh
logread -e switchyard
```

## 部署组件与升级

控制面镜像与部署入口见 [Dockerfile](../../deploy/Dockerfile)、[Helm values](../../deploy/chart/switchyard/values.yaml) 和[部署合同](../../spec/modules/operations/design.yaml)。构建镜像后，在私有 values 中配置镜像引用、配置/证书 Secret、独立存储及 bootstrap 持久卷，再安装：

```sh
docker build -f deploy/Dockerfile -t switchyard:local .
helm upgrade --install switchyard deploy/chart/switchyard -f PRIVATE_VALUES
```

升级控制面：

1. 更新私有 values 中的 `image.reference`。
2. Secret 或配置变化时，更新对应组件的 `configRevision`。
3. 再执行同一 Helm 命令。
4. 启用 `switchyard.commit-grants.v2` 或 `serve.releaseObjects` 前，先升级全部控制面副本。
5. 升级正式会话服务前应用 010 迁移（见下文迁移顺序）。

`switchyard serve --config FILE` 默认一体运行；分别指定 `--component api`、`compiler`、`coordinator` 可独立扩缩。API 使用配置的 mTLS 编译端点，编译进程只处理固定输入；协调进程使用明确的租户资源范围。
证据：[拆分运行的真实联测](../../verification/operations-split-runtime-2026-12-01.json)

## 可观测性

`probeListen` 提供 `/livez`、`/readyz` 和 `/metrics`，OTLP 使用标准 `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` 配置。

Prometheus 的 `rule_files` 可载入[基础告警](../../deploy/observability/alerts.yaml)，采集作业名使用 `switchyard` 前缀；默认规则覆盖进程不可采集、权威核对失败、协调阻止、操作错误比例，以及备份失败、备份过期（三小时）与异地副本缺失。备份指标由 `switchyard etcd-backup` 写入 textfile collector，细节见 [etcd 快照与异地备份](backup.md)。阈值按部署流量调整。

### 告警推送

Alertmanager 使用发行版或官方包，不打入 `switchyard-control`。Debian 可安装 `prometheus-alertmanager`，OpenWrt 使用可用的 `alertmanager` 包；仓库只提供[路由模板](../../deploy/alertmanager/alertmanager.yml)、[systemd 单元](../../deploy/systemd/switchyard-alertmanager.service)和可选的 [procd 脚本](../../deploy/openwrt/etc/init.d/alertmanager)。

1. 创建 `alertmanager` 用户和目录，把模板复制到 `/etc/alertmanager/alertmanager.yml`。
2. 凭据只放在 `/etc/alertmanager/secrets/`，目录权限 `0700`、属主 `alertmanager:alertmanager`，文件 `0600`、属主 `alertmanager`：`webhook_url`、`telegram_bot_token`、`smtp_password`。模板只引用 `url_file`、`bot_token_file`、`auth_password_file`，仓库不保存真实值。使用发行版单元时按该单元的用户调整属主。
3. 默认路由到 webhook；启用 Telegram 或邮件时在 `route.routes` 增加对应 receiver，并替换示例地址。
4. 主机使用 systemd 时：

   ```sh
   systemctl enable --now switchyard-alertmanager.service
   curl -fsS http://127.0.0.1:9093/-/ready
   ```

   使用发行版自带的 `prometheus-alertmanager.service` 时，把同一配置放到其 `--config.file` 路径，不要同时启用两个单元。

   路由器使用 procd 时，把脚本放到 `/etc/init.d/alertmanager`（`0755`），在 `/etc/config/alertmanager` 里设 `option enabled '1'`，数据目录默认 `/srv/alertmanager`，然后：

   ```sh
   /etc/init.d/alertmanager enable
   /etc/init.d/alertmanager start
   logread -e alertmanager
   ```
5. 验证规则：

   ```sh
   promtool test rules deploy/observability/alerts.test.yaml
   ```

   本地端到端验证可启动临时 Alertmanager，向 `/api/v2/alerts` 注入 `SwitchyardEgressDown`，确认 webhook 在一分钟内收到。

## 审计

审计部署须先应用 [008_audit_projection.sql](../../internal/adapters/postgres/migrations/008_audit_projection.sql)。正式 HTTPS 的 `/v1/audit/events`、`/v1/audit/event` 与可选 `grpc.audit` 提供逐页授权查询；投影可从 etcd 事实重建，不能反向修改意图。前端使用生成契约接入，完整审计页面仍在继续交付。
证据：[审计双副本验收](../../verification/audit-events-2026-12-01.json)

## 数据库迁移顺序

迁移文件位于 `internal/adapters/postgres/migrations/`，均应用到产品身份存储。

| 迁移 | 何时应用 |
| --- | --- |
| [001_bootstrap.sql](../../internal/adapters/postgres/migrations/001_bootstrap.sql) | 初始化管理员前，首次安装的第一步。 |
| [002_login_rate_limit.sql](../../internal/adapters/postgres/migrations/002_login_rate_limit.sql) | 启用正式浏览器登录入口前（登录节流）。 |
| [003_authorization.sql](../../internal/adapters/postgres/migrations/003_authorization.sql) | 首次运行 `switchyard authorize` 发布租户授权前。 |
| [004_local_sessions.sql](../../internal/adapters/postgres/migrations/004_local_sessions.sql) | 启用本地会话登记前；应用后既有登录需重新验证。 |
| [005_password_changes.sql](../../internal/adapters/postgres/migrations/005_password_changes.sql) | 开放用户自助改密前。 |
| [006_password_resets.sql](../../internal/adapters/postgres/migrations/006_password_resets.sql) | 正式会话服务运行前，且在使用 `reset-account-password` 前。 |
| [007_retired_password_operations.sql](../../internal/adapters/postgres/migrations/007_retired_password_operations.sql) | 正式会话服务把挂起改密与活动代次绑定前，也是退役操作恢复的前提。 |
| [008_audit_projection.sql](../../internal/adapters/postgres/migrations/008_audit_projection.sql) | 启用审计 API 前。 |
| [010_session_cookie_proofs.sql](../../internal/adapters/postgres/migrations/010_session_cookie_proofs.sql) | 升级正式会话服务前。 |

此外，目录中还有 `009_local_account_access.sql`，本文所依据的资料未说明其应用时机，因此不在此给出顺序；请以迁移文件本身为准。
