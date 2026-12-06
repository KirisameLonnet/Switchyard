# Switchyard

Switchyard 为多节点网络中的接入角色配置 Internet 路径，统一管理现有网关接口、规则和安装结果。数据面复用 BIRD、nftables、Linux 策略路由及 OPNsense PF/FRR。

当前仓库包含策略求值、受授权的意图预览与提交、Linux/OpenWrt/OPNsense 受控原生安装，以及双栈混合 Work 的持续协调、逐节点签名确认、后继和受控恢复。三类原生清单、角色绑定、对象/出口配置和审计均提供正式接口，支持能力及明确拒绝边界以模块规范为准。

## 当前交付状态

以下状态以仓库内 `verification/` 证据为准。证据未给出明确通过结论、或全量验收仍在重跑的能力，不作为已交付能力列出。

### 已交付能力

- 本轮后端已完成[集群部署与滚动演练](verification/operations-kubernetes-k3s-2026-12-01.json)、[20节点1000角色稳态基线](verification/routed-scale-steady-measurement-2026-12-01.json)和[同一控制面三平台GNS3联合验收](verification/final-gns3-topology-2026-12-01.json)。Kubernetes 与 k3s 演练均完成三个 Deployment 的实际滚动、etcd 少数成员故障后的多数派读写和恢复；外部 Linux 网关在演练期间通过 136 轮双栈报文及受管链摘要核对。该部署证据仅覆盖同一隔离宿主，尚未覆盖多宿主故障域、跨集群备份恢复，或在该环境向 OpenWrt、OPNsense 下发新 Work。20 节点 1000 角色稳态测量在固定物理宿主和 20 台 QEMU Linux 来宾中完成，四轮产品吞吐相对原生基线为 104.32%，达到 95% 门槛；该结果不覆盖物理网卡、其他平台或生产控制面持续同步负载。三平台联合验收覆盖 Linux、OPNsense 共用混合 Work 和 OpenWrt 独立 Work 的签名、原生安装、故障阻断与恢复；不推断物理设备吞吐、其他协议或完整前端界面。
- 晴轨控制台已接入真实服务，浏览器和三平台联合结果见[前端验收记录](verification/console-clear-track-full-frontend-2026-12-01.json)。角色、对象、出口、策略、安装记录及冲突修复的真实浏览器流程通过；视觉放行由 agy 独立评审。角色和接口清单使用真实 mTLS 上报的签名合成观察，A 当前可提交范围为 Linux 整接口 `all-block`；审计接口尚无时间戳和跨资源筛选，账户与授权浏览器写接口缺失时保持只读。
- [个人网络 GNS3 验收](spec/modules/verification/design.yaml)已覆盖原始十五客户端目标：22 台虚拟机保持运行，正式控制面与浏览器识别 10 个 LAN 与 5 个 WireGuard 客户端；两侧的直出、代理、分流及跨站家宽策略完成正式提交、原生安装和签名确认。原生 UCI、BIRD 及 PF 规则支持显式复制导入，修改导入后的平台规则已实际改变出口，原有声明保持不变。[最终记录](verification/personal-network-import-and-closure-2026-12-02.json)含 45 次真实访问：33 次成功、6 次策略阻断、6 次网站拒绝并告警，以及跨站断链、恢复和禁止直达家宽证据。复制导入不接管原文件；当前后端重启恢复、独立角色绑定抽屉及任意三跳自动 mesh/DNS 分流不由本次验收证明。[原生基线](verification/personal-network-native-baseline-2026-12-01.json)与[首次双侧安装记录](verification/personal-network-client-policies-2026-12-02.json)保留阶段范围。
- Linux、OpenWrt、OPNsense 原生清单采集、接口身份确认及授权汇总查询已提供正式接口：[Linux 原生清单](verification/inventory-native-2026-12-01.json) · [接口确认 API](verification/interface-confirmation-api-2026-12-01.json) · [清单汇总](verification/inventory-catalog-2026-12-01.json) · [OpenWrt 清单](verification/openwrt-inventory-serve-2026-12-01.json) · [OPNsense 清单](verification/opnsense-inventory-serve-2026-12-01.json)。
- 已登记客户端可在 Linux、OpenWrt、OPNsense 上完成原生发现与接线：[已登记客户端发现](verification/enrolled-client-discovery-2026-12-02.json)。
- 角色绑定已提供核心模型、正式预览/提交 API、原生安装与自动协调：[绑定核心](verification/role-binding-core-2026-12-01.json) · [正式绑定 API](verification/role-binding-api-2026-12-01.json) · [原生安装](verification/role-binding-installation-2026-12-01.json) · [自动协调](verification/role-binding-coordination-2026-12-01.json)。
- 地址对象组与稳定出口已提供正式 API：[对象库 API](verification/object-library-api-2026-12-01.json) · [稳定出口 API](verification/egress-target-api-2026-12-01.json) · [对象选择分组](verification/object-selection-groups-2026-12-03.json)。
- Linux 节点受管阻断可在明确作用域内执行：[Linux 阻断范围](verification/linux-block-scope-2026-12-01.json)。
- OpenWrt 已提供同租户受管声明的后继更新/删除及受控路由出口安装：[OpenWrt 声明后继](verification/openwrt-fw4-successor-2026-12-01.json) · [OpenWrt 路由激活](verification/openwrt-routed-activation-2026-12-01.json)。
- 新独立权威下的双平台原生接管、旧实例隔离及接管后发布已验证：[双平台接管](verification/mixed-native-takeover-2026-12-01.json) · [旧意图库源证明](verification/mixed-native-recovery-source-2026-12-01.json) · [接管后发布](verification/mixed-recovered-publication-2026-12-01.json)。
- OPNsense 发布可携带经授权的 DNS 策略投影：[DNS 策略投影](verification/opnsense-dns-policy-projection-2026-12-03.json)。
- PF 续代节点已验证本地受控退役恢复与激活失败后的签报补报：[PF 本地退役恢复](verification/pf-scope-retirement-local-2026-12-05.json) · [PF 激活失败补报](verification/pf-activation-failure-replay-2026-12-05.json)。
- PF 退役后的跨站策略改绑已通过验收：退役作用域引用被拒绝，显式选择后新 PF 可绑定到同一对端，原生安装确认且实际流量使用新 PF；[PF 退役后改绑](verification/pf-retired-scope-rebind-2026-12-05.json) · [交付 B 退役改绑复验](verification/delivery-b-retire-rebind-2026-12-06.json)。
- 交付 B 全量 14 阶段已在主干 `b39f3ab`（合入 `icsm-1334` 至 `icsm-1341` 全部界面改动后）通过 GNS3 隔离环境回归验收，全程零回执拒收，并完成全站桌面/移动端活体截图、独立 UX 终审（PASS）及仓库内夹具版本化（`internal/integration/deliveryb/README.md`）：[交付 B 全量回归验收](verification/delivery-b-full-2026-12-07.json) · [控制台最终 UX 复核](verification/console-final-review-2026-12-07.json) · [历史 bd433a6 验收](verification/delivery-b-full-2026-12-06.json)。该验收限于隔离 GNS3 拓扑，不证明极端宿主负载余量、生产网络或物理网卡吞吐。
- 角色绑定与提交操作可产生授权审计事件：[审计事件](verification/audit-events-2026-12-01.json)。
- 控制台已提供接入角色、节点接口清单与身份确认界面：[清单控制台](verification/inventory-console-2026-12-01.json)。

### 安装与升级

开发环境需要 Go 1.26 或更新版本、Git、Node.js 24、npm 12、make，以及读取私有 ICSM 上游的 GitHub 身份。初始化仓库内工具和前端依赖：

```sh
make bootstrap
```

控制面部署使用 [Dockerfile](deploy/Dockerfile) 和 [Helm chart](deploy/chart/switchyard/Chart.yaml)。首次启动前：

1. 将 [001_bootstrap.sql](internal/adapters/postgres/migrations/001_bootstrap.sql) 应用到独立产品身份存储。
2. 使用私有初始化配置创建管理员，并签发首个恢复权威代次：

   ```sh
   switchyard init-admin --config BOOTSTRAP_CONFIG --username ADMIN < PASSWORD_FILE
   switchyard provision-authority --config OPERATOR_CONFIG
   ```

3. 发布租户授权快照：

   ```sh
   switchyard authorize --config OPERATOR_CONFIG --change GRANTS_FILE
   ```

4. 若启用审计 API，先应用 [008_audit_projection.sql](internal/adapters/postgres/migrations/008_audit_projection.sql)。
5. 构建镜像并用私有 values 安装或升级：

   ```sh
   docker build -f deploy/Dockerfile -t switchyard:local .
   helm upgrade --install switchyard deploy/chart/switchyard -f PRIVATE_VALUES
   ```

升级控制面时更新私有 values 中的 `image.reference`；Secret 或配置变化时更新对应组件的 `configRevision`，再执行同一 Helm 命令。启用 `switchyard.commit-grants.v2` 或 `serve.releaseObjects` 前，先升级全部控制面副本。升级正式会话服务前应用 [010_session_cookie_proofs.sql](internal/adapters/postgres/migrations/010_session_cookie_proofs.sql)。

节点从控制台向导复制 `switchyard node-enroll` 命令；节点私钥和证书保存在权限 `0700` 的 `/etc/switchyard-node`。Linux 的常驻阶段路由与角色绑定服务分别见 [switchyard-node.service](deploy/systemd/switchyard-node.service) 和 [switchyard-binding.service](deploy/systemd/switchyard-binding.service)。OpenWrt 使用 [switchyard_fw4](internal/platform/openwrt/native/switchyard_fw4)；OPNsense 使用 [switchyard_stages](deploy/opnsense/switchyard_stages)、[configd 动作](internal/platform/opnsense/native/actions_switchyard.conf)、[受管规则脚本](internal/platform/opnsense/native/scoped_filter.php) 及 [switchyard_gateway](internal/platform/opnsense/native/switchyard_gateway)。仓库未提供节点二进制下载、校验或版本兼容矩阵命令。

### 已知限制

- Linux 内核清单观察缺少跨启动的配置身份，当前返回 `uncertain`/`unmanaged` 和可见性 `unknown`，不能直接用于自动绑定策略或推断出口可达性。OpenWrt、OPNsense 的可复用接口槽位也仍标记为 `uncertain`。
- 角色绑定当前只可编译 Linux 整接口聚合的 `all-block` 包；路由、其他分类与平台能力、控制台及跨代次持续安装不由该证据覆盖。
- 对象库与稳定出口只保存配置并返回 Work，不直接安装网络规则；完整策略消费及对象、出口、审计界面仍不完整。
- PF 保护窗口的整机与磁盘故障、绑定目标变化后的未知状态对账，以及跨代次恢复接管尚未完成验收。PF 受控退役的 mesh 变体首轮记录为失败：新 PF 已入册但没有前序时，原生准备入口因 `native-preparation-required` 拒绝；该路径随后由显式改绑（icsm-1325）解决，icsm-1316 已关闭，原记录保留为阶段范围；[PF 退役 mesh 记录](verification/pf-scope-retirement-2026-12-05.json) · [PF 替换复验](verification/pf-scope-retirement-replacement-2026-12-05.json)。
- Switchyard 不管理 WireGuard 授权、不创建跨站隧道，也不接管代理订阅和代理生命周期。外部修改冲突、不可识别源流量、未知版本和不可达出口均显式报告，不以隐式直连或持续覆盖掩盖。
- ICSM 依赖分析任务 `icsm-220`、`icsm-222`、`icsm-256`、`icsm-258` 因工具不接受决策 264 而保持 blocked；Go 包依赖已解耦，按裁定保留为工具例外，不阻塞交付。
- 交付 B 全量 14 阶段已在主干 `b39f3ab` 上通过 GNS3 隔离回归验收（见[交付 B 全量回归验收](verification/delivery-b-full-2026-12-07.json)与[控制台最终 UX 复核](verification/console-final-review-2026-12-07.json)），但不证明极端宿主负载下的阶段回报余量（见 ICSM 任务 `icsm-1351`）、生产网络或物理网卡吞吐；复杂现场撤下预览（Q1）已补充四类拒绝路径结构化日志并在复杂现场实测未复现 9 分钟阻断（[Q1 实测记录](verification/q1-withdraw-preview-2026-12-07.json)，`icsm-1344` 已关闭）。
- 晴轨桌面与移动动效已完成两期定向浏览器验收（[动效一期](verification/console-motion-phase-one-2026-12-05.json) · [动效二期](verification/console-motion-phase-two-2026-12-05.json)），独立视觉复核未另行签字；跨站家宽、多跳 mesh 与双栈 DNS 分流已在[交付 B 全量验收](verification/delivery-b-full-2026-12-06.json)及三平台专项记录（[Linux Mesh DNS](verification/linux-mesh-browser-dns-2026-12-03.json) · [OpenWrt 域名分流](verification/openwrt-ordered-dns-browser-2026-12-03.json) · [OPNsense DNS](verification/opnsense-dns-browser-2026-12-03.json)）验证，不扩展至任意未验证多跳拓扑。

前端接手从 [agy 设计入口](web/README.md#agy-设计接手入口)开始，精简简报位于[功能与验收合同](spec/modules/console/design.yaml)的 `context` 视图（agy 接手简报）。agy 负责全部前端规范、UI/UX、美学及用户操作逻辑，GPT 负责实现、后端配合、联调与验证。现有页面是功能参考；协议字段以 [Protobuf](api/switchyard/v1) 和 [OpenAPI](api/openapi.yaml) 为准。

OpenWrt 已实测首次双栈阻断的真实转发、已有连接、整机重启、未确认批次回退和 netifd 接口循环。平台验收使用 UCI/ubus 和原生服务生命周期，LuCI 是可选界面。OPNsense 已实测原生网关安装、本地回退及混合拓扑的跨平台故障防护。原生声明配置、受管对象所有权及按批次回退见 [Linux/OpenWrt 规范](spec/modules/linux/design.yaml)、[OPNsense 规范](spec/modules/opnsense/design.yaml)及[平台验收要求](spec/modules/verification/design.yaml)。

本地登录使用自托管 Ory Kratos。首个管理员由 `switchyard init-admin` 经受保护的 Unix socket 创建，PostgreSQL 持久记录初始化完成及封闭状态。`serve` 启动前检查这两项状态。下文列出账户禁用、改密、重置和独立权威恢复的运维入口。Cloudflare 不属于系统运行的必需依赖。

初始化前将 [bootstrap 迁移](internal/adapters/postgres/migrations/001_bootstrap.sql) 应用到独立的产品身份存储，并将 Kratos admin 监听配置为 `unix:/绝对路径/admin.sock`。该目录权限为 `0700`，Kratos 的 `serve.admin.socket.mode` 为十进制 `384`（`0600`）。各初始化进程使用同一产品身份存储和 Kratos 身份库。初始化配置是私有 JSON 文件，包含 `adminSocket`、`postgresDSN` 和 `requestKeyFile`。密钥文件包含随机生成的 32 字节，密码通过私有文件或管道交给标准输入。

```sh
switchyard init-admin --config BOOTSTRAP_CONFIG --username ADMIN < PASSWORD_FILE
```

初始化成功后会移除 admin socket 的文件系统入口。若 Kratos 重启重新创建该入口，运行 `switchyard init-admin --config BOOTSTRAP_CONFIG --seal` 后再启动控制面。`serve` 的 `bootstrapSocket` 指向同一路径，`postgres.dsn` 指向保存初始化状态的产品身份存储。遇到响应丢失，在账号完成前使用相同的配置和凭据恢复原操作。[隔离验证记录](verification/admin-bootstrap-2026-11-25.json)

`serve` 要求意图集群和独立恢复权威均使用 mTLS。意图集群连接配置在 `etcd`，独立权威地址及固定的 `headKey`、`clusterId`、`authorityId` 和 `epoch` 配置在 `recoveryAuthority`。首次安装通过 `switchyard provision-authority --config OPERATOR_CONFIG` 签发首个代次；配置中的 `initialHead` 绑定意图集群 ID、服务端公钥摘要及控制器证书摘要。使用权限分离的运维凭据运行 `switchyard maintenance --config OPERATOR_CONFIG` 可关闭旧代次。重新签发仍需恢复对账和节点验证。[旧快照封锁验证](verification/serve-restore-2026-11-25.json)

维护关闭新会话、账号及授权变更。维护配置增加可选的 `identity`，其中 `postgresDSN` 与 `principalBinding` 指定用于排空已获准操作的身份库。正式浏览器请求和账户运维共用该身份库上的准入锁。`disable-account` 的私有配置也须包含 `etcd` 与 `recoveryAuthority` 以验证活动代次。[身份维护隔离验收](verification/identity-maintenance-2026-11-25.json)

为计划内身份恢复，在首次签发配置的 `initialHead.identityOrigin` 固定 `principalBinding` 及 `product`、`kratos` 各自的 `clusterId`、`database` 和 `schema`。集群 ID 为 PostgreSQL `pg_control_system()` 中 `system_identifier` 的十进制字符串。进入维护并执行 `checkpoint-authority` 后，`switchyard checkpoint-identity --config IDENTITY_RECOVERY_CONFIG` 保存成对摘要。该配置包含 `recoveryAuthority`、`intentRoot`、`principalBinding`、`productPostgresDSN`、`kratosPostgresDSN`、`kratosSchema`、`productPostgresClusterId` 和 `kratosPostgresClusterId`。恢复到不同 PostgreSQL 集群后，配置目标 DSN 和目标集群 ID，再执行 `switchyard audit-identity-restore --config IDENTITY_RECOVERY_CONFIG`。远程数据库使用主机名验证 TLS。审核保持维护状态。[成对身份恢复验收](verification/identity-restore-pair-2026-11-25.json)

完成维护封存后，使用同一运维配置运行 `switchyard checkpoint-authority --config OPERATOR_CONFIG`，将该封存代次的意图内容摘要写入独立权威。运行 `switchyard audit-restore --config RESTORE_CONFIG` 核对封存快照的恢复结果。恢复配置使用目标集群的 `etcd` mTLS 连接和 `restoredClusterId`，并沿用原意图命名空间及退役代次的 `recoveryAuthority`。审核成功后仍处于维护状态。[恢复核对隔离验证](verification/restore-checkpoint-2026-11-25.json)

保持维护时，运行 `switchyard read-restored-release --config RESTORE_CONFIG --tenant TENANT --resource RESOURCE --work WORK` 读取已封存的精确制品。命令核对独立 checkpoint 和完整恢复命名空间，返回 `GetCommitWorkArtifactResponse` JSON；配置凭据须具备完整封存范围读取权。制品、清单或权威不符时拒绝输出。混合 v1/v2 均可交给 `explain-plan` 和 `project-route-plan` 核对；v1 投影返回对应平台节点制品，v2 返回分阶段节点制品。此读取不启用后继写权限。[混合制品恢复验收](verification/mixed-release-restore-2026-11-30.json)

含外置制品的历史要求在封存、恢复审核和后继恢复配置中提供同一制品存储的 `releaseObjects`，运维凭据只需读取。清单或原字节不可验证时保持维护。恢复精确对象后可继续签发，节点仍从作用域 etcd 记录接管。[跨存储恢复验收](verification/s3-checkpoint-recovery-2026-11-25.json)

身份库恢复并收齐当前节点轮次的签名回执后，运行 `switchyard reserve-recovered-authority --config RECOVERY_RESERVATION_CONFIG`。在身份恢复配置的基础上加入 `restoredIntent`（新集群的 mTLS 连接及原命名空间）、`restoredIntentClusterId`、`restoredIntentServerKeySha256`（服务端公钥摘要数组）、`recoveryId` 和 `nextEpoch`。同一前序代次只有一个候选，精确重试执行同样的核对。候选保持维护，后继写权限需在恢复握手后激活。[后继代次隔离验证](verification/recovery-reservation-2026-11-25.json)

混合 v2 路由已有维护源证明工具 `prepare-route-recovery`、`record-route-recovery` 和 `confirm-route-recovery`，配置包含 `etcd`、`recoveryAuthority` 和 `recoveryId`；替换准备使用 `previousRecoveryId`，收录使用 `--proof FILE`。工具核对精确封存的全部路由节点、原激活及发布历史，逐节点保存签名并拒绝缺失、伪造或旧轮次。源汇总已接入后继候选，按已声明的首次阻断及路由集合全部核对；缺任一节点时保持维护。[控制面源证明联测范围](verification/route-recovery-round-2026-12-01.json)

源节点使用 `node-routed-inspect-recovery` 或 `node-opnsense-inspect-recovery`，均指定 `--config FILE --sign-key FILE --projection FILE`，PF 还须指定 `--management FILE`。现有阶段节点配置增加 `recoveryId`，独立权威只读权限覆盖原 head/epoch/checkpoint、当前路由恢复轮次指针和自身挑战。投影须为原 Work 的精确作用域制品。节点在执行锁内核对真实原生状态并持久保存源签名，重试返回相同原件；旧意图集群可离线。该命令仍不推进接管 fence 或启用后继。[旧意图库停止后的双平台源证明联测](verification/mixed-native-recovery-source-2026-12-01.json)

后继代次保留后，使用原配置运行 `switchyard prepare-recovered-grants --config RECOVERY_RESERVATION_CONFIG` 核对两份恢复库的租户授权，并在独立权威保存递增代次清单。清单绑定同一后继，拒绝未完成或互相矛盾的授权。正式控制面仍处于维护。[恢复授权清单隔离验证](verification/recovery-grants-2026-11-25.json)

清单保存后，使用原配置运行 `switchyard stage-recovered-grant-ledger --config RECOVERY_RESERVATION_CONFIG`，在恢复后的 PostgreSQL 中原子推进授权代次。超时或丢失输出后，使用同一配置重试。该阶段由拥有目标身份库写权限的运维账号执行，意图集群和正式服务保持维护。[PostgreSQL 授权恢复隔离验证](verification/recovery-grant-ledger-2026-11-25.json)

PostgreSQL 推进成功后，运行 `switchyard stage-recovered-grant-fences --config RECOVERY_RESERVATION_CONFIG`。运维凭据需要更新恢复意图库中的租户授权栅栏，并在独立权威记录核对结果。命令可续跑已经完整推进部分租户的恢复，两个写入门仍保持封存。[意图授权栅栏隔离验证](verification/recovery-intent-grants-2026-11-25.json)

恢复授权校验成功后，使用同一运维配置运行 `switchyard prepare-node-takeover`。Linux 节点在现有节点配置中增加 `nextEpoch`、使用新只读凭据的 `restoredIntent` 及 `restoredIntentServerKeySha256`，再运行 `switchyard node-stage-takeover --config NODE_CONFIG --sign-key KEY_FILE`。运维用 `switchyard record-node-takeover --config RECOVERY_RESERVATION_CONFIG --receipt FILE` 收录各节点回执，再用 `switchyard confirm-node-takeover --config RECOVERY_RESERVATION_CONFIG` 核对全部节点。节点保留已安装规则并持久推进 fence，控制面仍保持维护。[节点接管隔离验证](verification/recovery-node-takeover-2026-11-25.json)

混合 v2 使用同一 `prepare-node-takeover` / `confirm-node-takeover`，路由节点分别运行 `node-routed-stage-takeover` 或 `node-opnsense-stage-takeover`，均提供 `--config FILE --sign-key FILE`，PF 另提供 `--management FILE`。配置增加 `nextEpoch`、新集群只读 `restoredIntent` 和 `restoredIntentServerKeySha256`。独立权威权限须覆盖原 head/epoch/checkpoint 和自身路由接管挑战；新集群权限只覆盖镜像及该作用域精确分配、历史、当前许可和激活。运维通过 `record-route-takeover --receipt FILE` 收录。节点持久 fence 在输出前生效，旧代次被本地执行入口拒绝。同一 Linux/PF 双栈拓扑已实测旧意图库停止、逐节点持久接管、旧集群和旧控制器复活隔离，以及新代次正式启用后的版本发布和原生安装。[双平台原生接管验收](verification/mixed-native-takeover-2026-12-01.json)

启用混合路由后，运行凭据还需只读原 epoch 的 `headKey/successors/<epoch>/node-takeover/routes/receipt/<tenant>/<node>/<namespace>`，各段使用现有 Base64URL 无填充编码。只授已登记作用域的精确键。首次新版本分配绑定该原签名和原确认水位，节点同时核对本机持久 fence；后续同代次发布使用普通前序。缺少证明或权限时保持拒绝，并保留可验证的原安装确认。[接管后发布控制面验收范围](verification/mixed-recovered-publication-2026-12-01.json)

正式启用须在 `restoredIntent` 中提供后继运行凭据，在 `restoredIntentOperator` 中提供可写权威镜像的独立运维连接，并在 `restoredKratos` 中配置已审核恢复实例的 HTTPS `endpoint` 和 `caPem`。节点接管核对后，先运行 `switchyard stage-recovered-writer --config RECOVERY_RESERVATION_CONFIG`，再运行 `switchyard activate-recovered-authority --config RECOVERY_RESERVATION_CONFIG`。配置仍引用旧维护 epoch，正式 `serve` 使用新 epoch、恢复后的存储和受限运行凭据。结果未知时重试相同命令与配置。[正式恢复启用隔离验证](verification/recovery-activation-2026-11-25.json) · [三成员联合恢复隔离验证](verification/recovery-quorum-activation-2026-11-25.json)

`serve` 的 `browserOrigin` 与 Kratos 的公共 base URL 一致，`ory.whoami` 指向受信的本机 HTTPS Kratos 监听器。应用身份存储须应用 [登录节流迁移](internal/adapters/postgres/migrations/002_login_rate_limit.sql)，各副本配置相同的 `postgres.key`，其值为 32 字节随机密钥的 Base64 编码。浏览器可在同源提交登录，并通过 `POST /self-service/logout` 撤销当前会话。[正式入口隔离联测](verification/serve-browser-2026-11-25.json)

节点接入向导由 `serve.nodeEnrollment` 启用。提供独立节点签发 CA 的 `caCertFile`、`caKeyFile` 和节点可达的 `inventoryEndpoint`（主机名或 IP 加端口），并配置 `grpc.inventory` 监听地址。节点 CA 仅加入清单监听器的客户端信任库。管理员需要租户资源的 `nodes.enroll` 权限；接口与设备数据仍按各自资源授权。

在目标节点安装对应平台的 Switchyard 二进制，从向导复制 `switchyard node-enroll` 命令并在提示时粘贴短期凭据。控制台使用私有 HTTPS CA 时，在命令追加 `--ca-file /绝对路径/controller-ca.pem`。使用一次或多次 `--client-interface NAME` 选择需要采集客户端的本机接口；默认采集接口清单。节点私钥及证书保存于权限为 `0700` 的 `/etc/switchyard-node` 目录。接入命令提交首次只读清单，之后以本机服务管理器运行 `switchyard node-enrollment-agent` 保持采集并自动轮换证书。向导仅在收到经过验证的清单后显示接入完成。

为身份恢复配置 `initialHead.identityOrigin` 时，可一并在 `initialHead.kratosServerKeySha256` 固定 Kratos 服务端公钥。后继的私有恢复配置使用 `restoredKratosServerKeySha256`，并由对应证书启动连接已复核身份库的本地 Kratos。后继服务要求公钥固定，所有浏览器及会话请求沿用独立权威的绑定。[Kratos 连接隔离验证](verification/recovery-kratos-binding-2026-11-25.json)

应用 [本地会话迁移](internal/adapters/postgres/migrations/004_local_sessions.sql) 后，既有登录需要重新验证以取得 Switchyard 会话登记。各副本使用相同的 `ory.principalBinding`。运维人员可通过 `switchyard disable-account --config OPERATOR_CONFIG --identity KRATOS_UUID` 禁止账户访问 Switchyard。私有配置包含 `postgresDSN`、`bootstrapSocket` 和 `principalBinding`。[双副本会话验证](verification/local-session-disable-2026-11-25.json)

会话和改密流程关联由正式服务绑定到独立权威签发的代次。首代登记可继续读取，后继要求重新登录；未完成的旧改密操作仍需可验证的运维恢复。[会话代次隔离验证](verification/recovery-session-scope-2026-11-25.json)

应用 [密码更改迁移](internal/adapters/postgres/migrations/005_password_changes.sql) 后，可从同源 `GET /self-service/settings/browser` 创建密码流程，用新密码、CSRF token 和 `method=password` 提交该流程。成功后使用新密码重新登录。响应丢失时，在原 Kratos 会话和流程有效期间，同源调用 `POST /self-service/settings/recover?flow=FLOW_ID` 可确认已应用的密码更改。[密码更改隔离验证](verification/local-password-change-2026-11-25.json)

正式会话服务还需要 [密码重置迁移](internal/adapters/postgres/migrations/006_password_resets.sql)。持有私有运维配置和恢复 socket 访问权的操作员可用 `switchyard reset-account-password --config OPERATOR_CONFIG --identity KRATOS_UUID --operation OPERATION_UUID < PASSWORD_FILE` 重置本地密码。运维配置在 `disable-account` 配置基础上增加 `resetKeyFile`、`recoverySocket`、`kratosPublicURL`、`kratosCAPEM` 和 `browserOrigin`。密钥文件保存私有的随机 32 字节。独立权威须固定活动 Kratos 公钥，恢复 socket 使用独立的 `0700` 目录和 `0600` 权限，管理 socket 与 HTTPS 监听必须连接同一个活动 Kratos 库。Kratos 26.2.0 需要启用原生 `code` 恢复和 `use_continue_with_transitions`。进程中断后使用相同操作 ID 和相同密码重试，原生结果未知期间账户保持关闭。[正式重置隔离验证](verification/local-durable-reset-2026-11-25.json)

应用 [退役操作迁移](internal/adapters/postgres/migrations/007_retired_password_operations.sql) 后，正式会话服务把挂起的普通改密与活动代次绑定。过期或没有原生成功记录时，通过成对身份库恢复并独立启用后继代次，再以 `reset-account-password --replace-retired PREVIOUS_UUID` 指定该账户的已退役操作，同时给出新的操作 ID 和新密码。相同代次或操作不符会保持账户关闭。[退役凭据恢复隔离验收](verification/local-retired-credential-recovery-2026-11-25.json)

升级正式会话服务前应用 [会话 Cookie 摘要迁移](internal/adapters/postgres/migrations/010_session_cookie_proofs.sql)。迁移后的新登录会登记摘要，已有有效会话可继续使用原登记。没有摘要的旧会话仍按原规则处理 Kratos 的 401。

应用 [授权迁移](internal/adapters/postgres/migrations/003_authorization.sql) 后，受保护的运维命令 `switchyard authorize --config OPERATOR_CONFIG --change GRANTS_FILE` 可发布租户的精确授权快照。变更包含 `operationId`、`tenantId`、`expectedRevision`、`commitGrants` 和 `readGrants`。初始修订前置值为 `0`。主体、资源和操作逐项授权，空列表可撤销相应权限。发布中断后使用同一操作 ID 和同一内容重试。[授权发布验证](verification/authorization-publication-2026-11-25.json)

正式 gRPC 监听共享专用客户端 CA，通过 `grpc.clientCaPem` 配置。运维人员可用 `mtls:v1:` 加客户端叶证书 DER 的小写 SHA-256 作为授权主体，按租户、资源和操作授予机器客户端所需权限。证书更换时为新摘要发布授权，并撤销旧摘要。浏览器使用独立的 HTTPS 会话入口。[正式 gRPC 联测](verification/serve-grpc-2026-11-25.json)

使用 `switchyard register-ingress-subject --config AUTHORITY_CONFIG --subject SUBJECT_FILE` 显式登记一个未管理角色。私有 JSON 提供 `tenantId`、`nodeId`、`ingressPointId`、`subjectId` 及可选 `alias`。用 `inventory.get-subject` 授权读取该角色 ID；正式 HTTPS 路径为 `/v1/ingress-subject`，查询字段为 `tenantId` 和 `subjectId`。机器调用可在 `grpc.inventory` 启用独立的 mTLS 监听。登记保留稳定 ID 并保持原生流量行为。[正式角色读取隔离验收](verification/ingress-subject-serve-2026-11-26.json)

Linux 原生清单使用 `switchyard node-linux-inventory --config PRIVATE_FILE --sign-key SEED_FILE`，单次采集真实接口并经 `grpc.inventory` 的 mTLS 节点 RPC 上报。私有 JSON 包含 `authority`（现有意图及独立权威连接）、`scope`（`tenantId`、`nodeId`、`namespaceId`、`ingressPointId`）、`sourceKey`、`receiver`（现有节点回执连接格式）、`journalDirectory` 和 `collector`（网络 namespace 的 `namespaceDevice`、`namespaceInode`）。先创建节点所属的 `0700` 日志目录；配置及 32 字节 Ed25519 seed 为本用户所属的私有文件。证书摘要登记到 `routedReceiptNodes`，公钥登记到独立权威 `routedSigners`，两者使用同一节点作用域。只读权威凭据覆盖精确 head/epoch 和意图权威镜像，节点不直接写入 etcd。

对 `nodeId` 授予独立的 `inventory.get-observation` 后，可用正式客户端分页读取 `/v1/inventory/observation`；必填查询为 `tenantId`、`nodeId`、`namespaceId`、`ingressPointId`、`sourceKind=INVENTORY_SOURCE_KIND_LINUX_NETLINK`、`sourceKey`，可选 `pageSize` 和 `pageToken`。每页都重新验证授权；快照变化返回 409 并要求重读。接口改名保持已证明连续的 ID，删除后同名重建取得新 ID。当前 Linux 内核观察缺少跨启动配置身份，明确返回 uncertain/unmanaged 及可见性 unknown，不能直接用于自动绑定策略或推断出口可达性。[原生清单通道验证](verification/inventory-native-2026-12-01.json)

正式客户端可调用 `InventoryService.ListInventory` 或 `GET /v1/inventory` 汇总读取四类清单，必填 `tenantId` 和 `kind`。`INVENTORY_CATALOG_KIND_NODES` 使用租户 ID 的 `inventory.list-nodes` 授权；`INVENTORY_CATALOG_KIND_INTERFACES`、`INVENTORY_CATALOG_KIND_SUBJECTS` 必填 `nodeId`，分别使用 `inventory.list-interfaces`、`inventory.list-subjects`；`INVENTORY_CATALOG_KIND_EGRESSES` 必填编译资源 `resourceId`，使用 `inventory.list-egresses`。可传 `pageSize` 和 `pageToken`，数据变更后从第一页重读。接口可加 `namespaceId`，角色可加 `ingressPointId`。出口候选保留冻结输入代次及摘要，要求身份确认；其原生引用不能直接当作接口 UUID 或实时可达性。[汇总清单验证](verification/inventory-catalog-2026-12-01.json)

OpenWrt 25.12.6 x86/64 可运行 `node-openwrt-inspect --inventory` 只读诊断 UCI/netifd 和内核清单，返回的 `collector` 可用于显式配置当前网络 namespace 范围。`node-openwrt-inventory --config PRIVATE_FILE --sign-key SEED_FILE` 沿用上述节点配置和签名发送器，查询来源为 `INVENTORY_SOURCE_KIND_OPENWRT_NETIFD`。逻辑配置键与内核设备名分开，暂存配置拒绝采集，缺少运行态的配置保持可见并标 unknown。UCI 节名可复用，当前仍返回 uncertain，不自动继承策略。真实虚拟机已完成到双副本的 mTLS 上报、分页读取、删除重建及整机重启续发验证。[OpenWrt 原生采集](verification/openwrt-inventory-native-2026-12-01.json) · [正式联合验收](verification/openwrt-inventory-serve-2026-12-01.json)

OPNsense 26.1.11_10 / FreeBSD 14.3-RELEASE-p16 的原生根网络域可运行 `node-opnsense-inspect --inventory` 诊断，使用 `node-opnsense-inventory --config PRIVATE_FILE --sign-key SEED_FILE` 上报，`collector` 显式提供 `{"expectedJailId":0}`，查询来源为 `INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD`。采集只投影原生接口配置键、设备名和描述，并读取实际地址族、链路及 MTU，不输出配置中的凭据。版本不支持或处于 jail 时拒绝采集。接口槽位可复用，仍标 uncertain；节点私有日志须位于受支持的持久文件系统，UFS 要求已验证的 VirtIO writethrough。正式双副本、实际设备改名、删除重建及整机重启续发已验证。[OPNsense 清单联合验收](verification/opnsense-inventory-serve-2026-12-01.json)

三类原生采集均把 `nativeVersion` 写入签名快照，正式读取从同一原件返回来源版本；历史观察缺少该字段表示版本未知。授权汇总清单已提供，资源身份确认提供正式会话/mTLS API、控制台确认交互（见[清单控制台](verification/inventory-console-2026-12-01.json)与[交付 B 全量验收](verification/delivery-b-full-2026-12-06.json)）及下述运维入口。

对 `nodeId` 发布独立的 `commitGrants` 操作 `inventory.confirm-interface` 后，正式客户端可调用 `InventoryService.ConfirmInterfaceIdentity` 或同源 `POST /v1/inventory/interface:confirm`。请求字段为 `tenantId`、`nodeId`、`namespaceId`、`ingressPointId`、`sourceKind`、`sourceKey`、`interfaceId`、`operationId`、`observationSha256` 及 `expectedRevision`（HTTP JSON 使用十进制字符串）。来源枚举与清单读取相同，证明摘要从原观察取得。浏览器使用正式登录会话及同源保护，机器使用 `grpc.inventory` 的专用客户端 CA。返回值是不可变历史结果，当前有效性继续从清单读取。撤权后原操作重试也会拒绝。[正式确认 API 验证](verification/interface-confirmation-api-2026-12-01.json)

包含新操作时授权命令发布 `switchyard.commit-grants.v2`，保留旧 v1 摘要和语义。升级所有服务副本后再授予新权限；旧版本不能读取 v2 授权。清单读取和策略提交权限分别授予。

使用 `switchyard confirm-interface-identity --config AUTHORITY_CONFIG --request CONFIRMATION_FILE` 明确确认当前接口。私有请求 JSON 包含 `reference`、`operationId`、`expectedRevision` 和 `observationSha256`。`reference` 包含 `scope`（`tenantId`、`nodeId`、`namespaceId`、`ingressPointId`）、`source`（`kind` 为 `linux-netlink`、`openwrt-netifd` 或 `opnsense-configd`，以及 `nativeKey`）及 `interfaceId`。证明摘要取自正式读取的 `observationSha256`，首次修订前置值为 `0`。操作身份由活动权威登记的意图写证书取得。精确重试返回原记录，使用 `switchyard inspect-interface-identity --config AUTHORITY_CONFIG --reference REFERENCE_FILE` 查看当前是否仍有效；该文件直接保存上述 `reference` 对象。

汇总接口的 `identityResolution` 单独显示确认状态与来源记录；原生观察保持原始签名及 uncertain/unmanaged 状态。改名保留已确认引用，删除、启动或来源变化后重新确认。同名重建和其他接入点不会继承确认。绑定和出口后续须固定确认修订，确认本身不产生网络安装。[资源身份确认验证](verification/interface-confirmation-2026-12-01.json)

角色绑定已提供确定策略版本、确认修订、显式托管范围、原生预览、带 Work/审计的原子提交、自动协调与控制台界面（[绑定核心验证](verification/role-binding-core-2026-12-01.json) · [正式绑定 API 验证](verification/role-binding-api-2026-12-01.json) · [绑定自动协调](verification/role-binding-coordination-2026-12-01.json) · [常驻绑定节点联合验收](verification/role-binding-native-joint-2026-12-01.json) · [晴轨角色绑定](verification/console-role-binding-2026-12-01.json)）。独立 `RoleBindingService` 当前仅编译 Linux 整接口聚合的 all-block 包；三平台逐客户端路由策略绑定通过设备策略工作台交付（见[交付 B 全量验收](verification/delivery-b-full-2026-12-06.json)）。

正式客户端用 `RoleBindingService` 或 `/v1/role-binding` GET、`/v1/role-binding:preview` POST、`/v1/role-binding:submit` POST。机器调用共享 `grpc.release` 的 mTLS 监听；浏览器写入使用同源登录保护。所有请求指定 `tenantId`、`nodeId`、`ingressPointId`、`subjectId`，绑定资源 ID 由服务端派生。对该 ID 授予 `intent.get-current` 读取、`commit-intent` 提交；预览和提交受管配置还需对策略包资源单独授予读取。`binding` 包含 `schemaVersion=switchyard.role-binding.v1`、明确的 `managed`，受管时另带固定策略引用及托管范围。创建使用 `createIfAbsent=true`，更新使用 `expectedRevision`；提交增加 `requestId`、`idempotencyKey` 和预览的 `planHash`。HTTP 修订为十进制字符串，未知/重复/null 字段拒绝。读取修订 `0` 表示已登记且尚未绑定；提交返回的 Work 和版本不表示已经安装。完整字段见生成的 [OpenAPI](api/openapi.yaml)。

绑定的运维编译依据可通过现有 `register-compilation-inputs` 登记整接口聚合角色。先升级所有服务和运维程序，再提供可选的 `roleBinding`：`schemaVersion=switchyard.role-binding-aggregate-assignment.v1`、`subject`（`tenantId`、`nodeId`、`ingressPointId`、`subjectId`）、完整 `interface` 引用及 `confirmationRevision`。`resourceId` 为完整角色规范 JSON 的 `role-binding-` 加 SHA-256；单个 Linux scoped 附件的 `leaseId` 必须与它相同。输入只接受一个原生入口，每个明确地址族以唯一 `/0` 表示整接口；不支持据此声明客户端身份。登记会固定当前角色和接口确认，并保留专用链及聚合入口；确认过期或原生名改变时，新的代次拒绝旧依据。历史精确重试仅表示原登记存在。此入口准备绑定依据，当前普通策略预览和提交不能写绑定资源。[聚合依据验证](verification/role-binding-inputs-2026-12-01.json)

既有绑定可用 `roleBindingRemovalOnly=true` 登记仅用于移除的后继输入，更新专用链基线时保留原聚合声明、入口及链位置；接口消失时仍需原占用完整。此模式不能首次登记或用于受管绑定，不自动迁移或释放原生租约。解绑制品只清空专用链并恢复原生过滤。

Linux 整接口聚合 all-block 绑定使用 `switchyard authorize-binding --config AUTHORITY_CONFIG --permit PERMIT_FILE` 签发独立执行许可，再由节点执行 `switchyard node-binding-apply --config NODE_CONFIG --sign-key SEED_FILE`。节点私有配置包含 `authority`、精确 `permit`、`nftPath`、`lease`（现有 nftables 租约及 namespace device/inode）和 `journalDir`（私有 `0700` 持久目录，与其他原生执行共用）。许可固定 Work、制品与输入，后继须引用已确认前序和精确链基线。输出原签名回执后，运维使用 `switchyard record-binding-receipt --config AUTHORITY_CONFIG --receipt RECEIPT_FILE` 原子保存回执与角色确认水位。[绑定节点执行验证](verification/role-binding-installation-2026-12-01.json)

自动安装在 `serve.bindingCoordinator` 明确列出最多 32 个 `tenantId`、`resourceId`，并通过 `routedReceiptNodes` 登记节点证书与作用域。节点运行 `switchyard node-binding-watch --config NODE_CONFIG`；私有配置包含 `authority`、`resourceId`、`signingKey`、`receipt`（现有 mTLS 节点接收端格式）、`nftPath`、`lease` 和 `journalDir`。etcd 运行凭据只读自身分配、所引用的绑定发布/输入、已登记角色及自身来源/确认/占用和 writer 镜像；回执经 `grpc.work` 的生成节点 RPC 上报。未知响应和重启使用同一持久原件，过期未确认尝试仅可对相同目标续签；目标推进且首个结果未知时保持等待对账。[绑定自动协调验证](verification/role-binding-coordination-2026-12-01.json)

安装记录现可查询绑定 Work，分别显示提交、目标、分配、节点确认及原生观察。节点在回执确认后约每 10 秒只读核对专用规则链，签名报告匹配、冲突或未知；匹配样本超过 30 秒显示过期，重复上报不刷新原时间。`receipt-confirmed` 是历史安装确认，原生观察也不证明 Internet 或整个平台健康。[绑定安装状态与原生观察验证](verification/role-binding-health-2026-12-01.json)

Linux 整接口聚合 all-block 绑定已在同一隔离环境联通真实 netlink 采集、接口身份确认、正式会话 API、双 `serve`、只读 etcd 节点及 `node-binding-watch`。双栈实测另一入口保持独立、内网/管理地址豁免、常驻进程重启、外部冲突只报告，以及解绑恢复原生过滤。运行 `internal/integration/orykratos/test_isolated.sh serve-role-binding-native` 可复现此场景；完整角色管理界面、路由/客户端/跨平台绑定和跨代次恢复继续交付。[常驻绑定节点联合验收](verification/role-binding-native-joint-2026-12-01.json)

对象库已提供 `GET /v1/object-library`、`POST /v1/object-library:preview` 和 `POST /v1/object-library:submit`，并在现有 `grpc.release` 监听提供生成的 `ObjectLibraryService`。请求明确租户和库 ID，地址组与规则源引用通过独立修订、PlanHash、授权 CAS 和幂等键提交；预览给出逐组变化及仅配置的效果，提交返回 Work。对象变更不安装网络规则。已在真实双副本与两租户验证会话/mTLS、旧预览拒绝、并发及重放。[对象库核心](verification/object-library-core-2026-12-01.json) · [正式对象库 API 验收](verification/object-library-api-2026-12-01.json)

首次预览前，运维用 `switchyard register-object-library-sources --config AUTHORITY_CONFIG --sources INPUT_FILE` 登记该库的来源代次。私有输入为 `switchyard.object-library-sources.v1`，包含 `tenantId`、`libraryId`、从 1 开始的 `generation` 及 `sources`（同租户 `switchyard.compile-rule-sources.v2` 快照）；手工地址库也须显式登记空来源列表。同代精确重试不改写，后继须逐代推进；来源更新不替换已提交库的旧引用。完整策略消费及对象界面继续实现。

稳定出口已提供 `GET /v1/egress-target`、`POST /v1/egress-target:preview` 和 `POST /v1/egress-target:submit`，以及同一 `grpc.release` 上的生成 `EgressTargetService`。出口固定来源资源代次与摘要、已确认接口及确认修订、各地址族候选和租约；PF 保留角色上下文。预览和写入分别需要出口提交权、来源目录读取权和节点观察读取权，更新预览另需出口读取权。名称别名独立保存，原生名称和网关来自已核验来源。已验证双副本、两租户、CAS、重放和撤权；效果仅为保存配置及 Work，完整策略消费与出口界面继续实现。[稳定出口 API 验证范围](verification/egress-target-api-2026-12-01.json)

使用 `npm --prefix web run build` 构建控制台，将 `serve` 的 `webRoot` 指向构建目录的绝对路径。浏览器可在“接入角色”和“节点与接口”按授权范围查询、分页及查看原生属性；接口身份确认先预览依据，响应未知时沿用原操作号重试。失权清除原数据，断线显示上次结果已过期；确认不托管流量。策略包支持读取、阻断规则编辑、预览和意图提交。安装记录按租户、资源和工作 ID 查询提交版本、目标版本、逐节点确认版本和签名观察摘要。完整绑定、对象及审计界面继续开发。[清单与确认界面验证](verification/inventory-console-2026-12-01.json) · [策略操作验收](verification/control-console-2026-11-25.json) · [双节点安装记录验收](verification/routed-console-installations-2026-11-25.json) · [混合平台冲突显示验收](verification/mixed-work-console-2026-11-26.json)

在私有运维配置下执行 `switchyard register-compilation-inputs --config AUTHORITY_CONFIG --inputs SNAPSHOTS` 可登记纯阻断或固定双栈主机路由发布的编译依据。配置使用 `etcd` 和 `recoveryAuthority`。输入 JSON 包含 `tenantId`、`resourceId`、从 1 开始的 `generation`、`inventory`、`capabilities` 和 `sources`。每个快照包含 `Kind`、`Version`、小写 SHA-256 `Digest` 和 Base64 `Content`，种类依次为 `inventory`、`capabilities` 和 `sources`。对登记资源，`/v1/intent:preview` 返回提交所需的 `planHash`，已有资源传 `expectedRevision`，创建传 `createIfAbsent`。Work 可核对同事务持久化的计划和制品摘要。[纯阻断发布隔离验收](verification/atomic-release-2026-11-25.json) · [主机路由发布隔离验收](verification/routed-host-publication-2026-11-25.json)

大制品发布使用 `serve` 的可选 `releaseObjects`。在全部控制面副本升级后配置同一个 S3 `endpoint`、`region`、`bucket` 和 `caPem`，并用 `credentialsFile` 指向私有绝对路径。凭据 JSON 包含 `accessKeyId` 和 `secretAccessKey`。临时凭据还需提供 `sessionToken` 和 `expiresAt`。存储角色需要条件创建和读取权限，删除由独立的回收角色管理。对象不可验证时，Work 查询和幂等重放返回不可用。S3 进程恢复后可以用原提交内容和幂等键续发。[S3 崩溃续发验收](verification/s3-crash-resume-2026-11-25.json)

`switchyard import-rule-sources --config PRIVATE_FILE` 从配置的租户目录导入 `cidr-list.v1` 普通文件。私有 JSON 包含 `tenantId`、`version`、绝对目录 `root` 及 `sources` 列表。每个来源填写 `sourceId`、`groupId`、`format`、`upstreamVersion`、`upstreamSha256`、目录内的相对 `file` 与 `maximumBytes`，可同时填写 Base64URL 无填充的 Ed25519 `signer`、`signature`。输出的 `snapshot` 用于登记的 `sources`，`addressGroups` 用于候选意图。编译时使用这些组须保留完整成员。任何一项导入失败均返回错误，原登记代次可继续使用。[本地规则源和实际路由验收](verification/linux-routed-ip-source-2026-11-25.json)

运维可用 `switchyard authorize-routed --config AUTHORITY_CONFIG --permit PERMIT_FILE` 签发当前路由 Work 的节点授权。授权包含租户、节点和命名空间、目标和期望前置修订、观察代次、PlanHash、制品摘要、原生租约、有效期及独立代次和递增节点 fence。节点以 `switchyard node-routed-plan --config NODE_CONFIG` 通过只读 mTLS 领取本作用域的原生程序与 PlanHash 证明。配置包含 `authority` 及带本地期望的 `request`。冻结观察或目标修订推进会使旧授权失效。领取结果供后续节点协调使用。[路由节点授权隔离验收](verification/routed-node-authorization-2026-11-25.json)

Linux 节点使用 `switchyard node-routed-prepare --config NODE_CONFIG` 检查两条已挂接的 nftables 租用链和实际双栈路径。使用 `switchyard node-routed-apply --config NODE_CONFIG` 安装或更新该节点的路由。后续版本须以前一版已确认的链摘要和递增 fence 签发。切换期间保留同路径且同时满足旧、新防护的地址和端口。恢复旧策略时发布一个新版本。配置在领取配置上增加 `nftPath`、`leases.prerouting`、`leases.forwarding` 和 `returnTable`，安装还需要持久、由运行用户拥有且权限为 `0700` 的 `journalDirectory`。响应未知时对同一制品重试，节点按持久日志和内核读回确认。制品须含下一跳防护，已有旧制品的部署需重新预览和发布。[Linux 路由预检](verification/linux-routed-preflight-2026-11-25.json) · [首次双栈安装](verification/linux-routed-install-2026-11-25.json) · [双栈版本切换](verification/linux-routed-transition-2026-11-25.json) · [区间变更验收](verification/linux-routed-interval-transition-2026-11-25.json)

控制面镜像与部署入口见 [Dockerfile](deploy/Dockerfile)、[Helm values](deploy/chart/switchyard/values.yaml) 和[部署合同](spec/modules/operations/design.yaml)。构建镜像后，在私有 values 中配置镜像引用、配置/证书 Secret、独立存储及 bootstrap 持久卷，再安装：

```sh
docker build -f deploy/Dockerfile -t switchyard:local .
helm upgrade --install switchyard deploy/chart/switchyard -f PRIVATE_VALUES
```

`switchyard serve --config FILE` 默认一体运行；分别指定 `--component api`、`compiler`、`coordinator` 可独立扩缩。API 使用配置的 mTLS 编译端点，编译进程只处理固定输入；协调进程使用明确的租户资源范围。`probeListen` 提供 `/livez`、`/readyz` 和 `/metrics`，OTLP 使用标准 `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` 配置。[拆分运行的真实联测](verification/operations-split-runtime-2026-12-01.json)

Prometheus 的 `rule_files` 可载入[基础告警](deploy/observability/alerts.yaml)，采集作业名使用 `switchyard` 前缀；默认规则覆盖进程不可采集、权威核对失败、协调阻止及操作错误比例，阈值按部署流量调整。

审计部署须先应用 [008_audit_projection.sql](internal/adapters/postgres/migrations/008_audit_projection.sql)。正式 HTTPS 的 `/v1/audit/events`、`/v1/audit/event` 与可选 `grpc.audit` 提供逐页授权查询；投影可从 etcd 事实重建，不能反向修改意图。前端使用生成契约接入，完整页面由前端负责人交付。[审计双副本验收](verification/audit-events-2026-12-01.json)

## 本地意图分析

使用现有意图 JSON 文件运行离线分析，明确指定文件所属租户和快照版本：

```sh
go run ./cmd/switchyard analyze --tenant TENANT --version VERSION --file PATH
```

命令输出 JSON 格式的规则来源和有限诊断，并计算输入内容的 SHA-256。它只读取指定的本地普通文件；目前支持 Unix 平台，其他平台会拒绝运行。结果不是完整验证、路径安全证明或可安装计划，也不会执行网络变更。

也可对单条流量进行离线策略求值：

```sh
go run ./cmd/switchyard evaluate --tenant TENANT --version VERSION --file PATH \
  --src SOURCE_IP --dst DESTINATION_IP --protocol 6 --port 443 \
  --unavailable PRIMARY_EGRESS --available BACKUP_EGRESS
```

协议使用 IP 协议号；协议和端口可省略，表示未知。`--available` 与 `--unavailable` 可重复提供不同出口；没有声明的出口状态为未知，求值不会将其当作不可用或自动直连。此操作假定策略已经绑定到要分析的主体，出口状态由用户提供；结果不证明实际可达、ACL 或安装安全。

对比同一租户的基线和候选快照对一条流量的求值：

```sh
go run ./cmd/switchyard compare --tenant TENANT \
  --baseline-version BASE_VERSION --baseline-file BASE_PATH \
  --candidate-version NEW_VERSION --candidate-file NEW_PATH \
  --src SOURCE_IP --dst DESTINATION_IP --protocol 6 --port 443 \
  --unavailable PRIMARY_EGRESS --available BACKUP_EGRESS
```

两侧共享流量和用户提供的出口状态，输出各自的版本、内容摘要和求值结果。`match` 只比较命中的规则 ID 或默认动作是否相同，不证明两份快照的规则定义或身份相同；`outcome` 比较状态、原因和选定出口，显式阻断与出口全部不可用导致的阻断不同。无法确定时为 `unknown`。输入或计算出错时不输出部分对比；结果只覆盖指定流量，不是完整语义差异或安装安全证明。

也可离线查看两份快照中已解析规则的结构差异：

```sh
go run ./cmd/switchyard diff --tenant TENANT \
  --baseline-version BASE_VERSION --baseline-file BASE_PATH \
  --candidate-version NEW_VERSION --candidate-file NEW_PATH
```

输出包含规则增删、顺序与字段变化、默认动作及相关地址来源。流量比较覆盖双方规则诱导的 IPv4、IPv6、协议与传输目的端口类别。正式预览可展示受影响示例以及无法判定或超过计算上限的状态。实际路径安全和安装状态需另行验证。[流量比较验收记录](verification/policy-impact-2026-11-25.json)

使用四类本地冻结快照编译纯阻断策略，输出租户的 Linux nftables 计划及其摘要。入口和能力快照格式见[核心计算器](spec/modules/compiler/design.yaml)。

```sh
go run ./cmd/switchyard compile --tenant TENANT --compiler-version COMPILER_VERSION \
  --intent INTENT_FILE --intent-version INTENT_VERSION \
  --inventory INVENTORY_FILE --inventory-version INVENTORY_VERSION \
  --capabilities CAPABILITIES_FILE --capabilities-version CAPABILITIES_VERSION \
  --rule-sources SOURCES_FILE --rule-sources-version SOURCES_VERSION
```

编译只读取指定快照。隔离测试通过 Linux 内核验证了生成事务对 IPv4/IPv6 入口的作用范围。[隔离验证记录](verification/linux-block-compile-2026-11-25.json)

以 `--compiler-version switchyard.mixed-route.release.v1` 可生成 Linux 与 OPNsense 混合制品。正式预览、提交和制品下载也支持该编译器。混合清单与能力快照各自包含 `linux`、`opnsense` 两段。制品绑定两个平台的原生计划、一份依赖图及单个 PlanHash。`explain-plan` 用该哈希解释具体入口；Work 按节点报告确认进度。正式协调器先签发下游许可，读到同发布的 OPNsense 安装回执及新鲜签名观察后才签发依赖它的 Linux 许可。已激活上游的故障补偿和真实混合转发仍待联测。[混合离线编译验证](verification/mixed-route-compiler-2026-11-25.json) · [正式混合发布联测](verification/mixed-route-formal-release-2026-11-26.json) · [正式自动协调验收](verification/opnsense-automatic-follow-2026-11-26.json)

以 `--compiler-version switchyard.mixed-route.release.v2` 可离线编译新版混合快照，分开入口保护、回程准备及入口激活，`explain-plan` 可按 PlanHash 核对 PF 回程选路。指定同一哈希并运行 `switchyard project-route-plan --tenant TENANT --plan FILE --plan-hash SHA256 --node NODE --namespace NAMESPACE --platform linux|opnsense` 可取出单作用域制品。正式发布按冻结能力快照选择 v1 或 v2。v2 已支持两个平台的初始原生激活；Linux 分阶段后继已实测原版、收紧版及复制原意图的新版本，并覆盖进程中断后的离线过期恢复和重试。OPNsense 分阶段后继已在单节点实测 B→A→B 网关切换和原签名/原生日志归档。同一双平台拓扑也已实测三版本自动推进、Linux 未确认写后离线恢复、逐版双栈放行/拒绝及四条既有 TCP 连接保留。跨权威代次接管及其余能力组合仍在实现。[分阶段编译和原生 FIB-0 观察验收](verification/mixed-stage-compiler-2026-11-26.json) · [作用域制品验证](verification/mixed-stage-projection-2026-11-26.json)

v2 运维入口 `assign-route-stages`、`issue-route-stage`、`claim-route-stage` 和 `record-route-stage-receipt` 使用私有 `--config` 与 `--input`。分配输入绑定发布和节点作用域；签发再指定阶段、操作 ID 和有效秒数；领取输入为完整许可，收录输入为节点签名阶段回执。已登记证书的节点可通过 Work mTLS 的 `ClaimRouteStage` 和 `RecordRouteStageReceipt` 领取与收录。只有激活回执推进 Work 安装版本。[正式混合阶段控制面验收](verification/mixed-stage-authority-2026-11-26.json) · [正式节点 mTLS 验收](verification/mixed-stage-mtls-2026-11-26.json)

Linux 可用 `node-routed-prepare-return --config FILE --sign-key FILE [--permit FILE] [--refresh]` 核对实际双栈直连回程并通过 Work mTLS 上报。节点配置包含只读恢复权威、作用域、mTLS 接收端、`journalDirectory`、`returnTable` 与两条原生链租约。冻结能力为 `linux.nodes[].return` 提供 `table` 和 `directRoutes`，每项登记原生 `interface` 与 `prefix`。[Linux 原生回程阶段验收](verification/linux-native-stage-return-2026-11-26.json) · [Linux 分阶段后继验收范围](verification/linux-staged-successor-native-2026-11-30.json) · [OPNsense 分阶段后继验收范围](verification/opnsense-staged-successor-native-2026-11-30.json) · [双平台联合后继验收](verification/mixed-native-successor-2026-11-30.json)

如果 OPNsense 的回复经过具有实际出接口的 Linux 节点，可在该 Linux 冻结回程能力中用 `transitRoutingContextId` 映射路径的选路上下文到 `table`。节点将逐流核对实际 FIB、进出接口、下一跳及 MTU。该版本支持无地址变换和无标记的 IP 回程。[混合过境回程编译及 Linux 原生验收](verification/linux-stage-transit-return-2026-11-26.json)

OPNsense 可用 `node-opnsense-prepare-return --config FILE --sign-key FILE [--permit FILE] [--refresh]` 领取 v2 回程阶段，核对 FIB 0 并经正式 Work mTLS 上报持久签名。配置包含只读恢复权威、节点作用域和 mTLS 接收端。两个平台省略 `--permit` 时由 Work 返回该证书作用域的当前许可。完成后可加 `--refresh` 重新核对回程并续报，原安装许可到期后也可执行。[OPNsense 原生回程阶段验收](verification/opnsense-native-stage-return-2026-11-26.json) · [节点许可发现验收](verification/mixed-stage-discovery-2026-11-26.json)

`node-routed-prepare-egress` 和 `node-opnsense-prepare-egress` 使用同一节点配置和领取流程。Linux 核对受管标记所选的 RPDB、FIB 及已登记 WireGuard 状态，OPNsense 核对厂商网关模型、活动 PF 和 FIB 0 的实际下一跳。两个命令分别持久保存出口阶段的签名，并支持 `--refresh`。[原生出口准备验收](verification/mixed-native-stage-egress-2026-11-26.json)

`node-opnsense-protect-ingress` 使用同一配置领取入口保护，确认活动 PF 的受管规则、默认拒绝顺序及接口。原生规则放宽时拒绝回执；配置还原后可重新核对，并用 `--refresh` 续报。[OPNsense 原生入口保护验收](verification/opnsense-native-stage-protect-2026-11-26.json)

`node-routed-protect-ingress` 为初次发布安装只阻断本计划受管源的 nftables 防护。持久记录核对分类链与原生前态，允许在中断后识别同一批规则和重发原签名。完成后可用 `--refresh` 核对该批的活动防护。[Linux 原生入口保护验收](verification/linux-native-stage-protect-2026-11-26.json)

`node-routed-activate-ingress` 使用相同的节点配置，核对已签署的出口、回程及入口保护后，在同一 nftables 事务切换两条受管链。若原生写入中断，可按当前许可恢复原批，失去前置确认时将仍受本批控制的链退回仅丢弃状态。[Linux 初始入口激活验收](verification/linux-native-stage-activation-2026-11-26.json)

Linux 初始激活收录后，`node-routed-activate-ingress --observe-protection` 可核对现行分类链和转发防护并续报。该观察引用原入口保护和激活两份不可变回执。原许可到期后仍可测量，完整路径就绪由对应阶段继续核对。[Linux 入口防护衔接验收](verification/linux-stage-guard-handoff-2026-11-26.json)

`node-opnsense-activate-ingress --config FILE --management FILE --sign-key FILE [--permit FILE] [--refresh]` 核对三个准备阶段及独立管理路径，通过注册的 configd 动作写入受管网关并重载原生 PF。首次激活要求本地恢复服务运行。节点可经另一 Work 副本精确重发持久回执或复核现行网关。[OPNsense 初始入口激活验收](verification/opnsense-native-stage-activation-2026-11-26.json)

OPNsense 未产生阶段签名的激活会在截止后由本地服务核对并恢复，即使独立管理路径断开。已过期批次的原生回退确认、冻结目标依然匹配后，可在更高尝试栅栏下重新激活。[OPNsense 非确认批次恢复和重试验收](verification/opnsense-stage-recovery-retry-2026-11-26.json)

使用 `node-routed-follow-stages` 或 `node-opnsense-follow-stages` 并提供 `--config FILE --sign-key FILE`，可持续处理初始发布。Linux 节点自动领取当前入口激活许可，并在安装后核对活动防护。OPNsense 增加 `--management FILE` 时自动激活，省略此项时持续核对三个准备阶段。节点重启后可经另一 Work 副本复核原生状态和既有签名。[节点常驻准备验收](verification/mixed-native-stage-follow-2026-11-26.json) · [常驻初始激活验收](verification/mixed-native-stage-follow-activation-2026-11-26.json)

Linux 未签名的初始激活到期后，可用相同配置和密钥执行 `node-routed-recover-activation --config FILE --sign-key FILE`，在 Work 离线时按本批日志恢复原保护。常驻节点也会检查本地到期恢复。恢复保留原保护回执，并签署句柄变化后的新读回；Work 恢复后可对同一目标使用更高尝试栅栏重新安装。外部修改保持冲突。[离线超时恢复与重新安装验收](verification/linux-stage-expiry-retry-2026-11-30.json)

已确认的初始混合发布中，Linux 常驻节点可根据当前下游签名冲突进入受管源保护，保留原安装历史。原生冲突修复后，使用同一配置和密钥执行 `node-routed-change-guard --config FILE --sign-key FILE --action resume`，经正式 Work 核对更高保护 fence 与新鲜依赖后恢复。通信失败保持原有转发或已进入的保护状态。[Linux 上游保护与显式恢复验收](verification/mixed-linux-guard-change-2026-11-30.json) · [保护与恢复签名前中断验收](verification/mixed-linux-guard-crash-2026-11-30.json)

OpenWrt 使用独立的原生安装入口。携带旧版 OpenWrt 能力编码的新编译返回 `unsupported-capability`，历史制品可通过 `explain-plan` 复核。实际 OpenWrt 25.12.6 来宾中的 Linux 写入入口同样拒绝，原生 rpcd 超时实验还观察到同包独立编辑一并被撤销。[OpenWrt 原生能力和回退边界验证](verification/openwrt-native-boundary-2026-11-25.json)

在 OpenWrt 25.12.6 x86/64 上运行 `switchyard node-openwrt-inspect`，可独立读取 UCI 已提交声明、netifd 接口状态、fw4 渲染结果及活动 nftables 表摘要。共享 UCI 待提交修改或两次采样不一致时返回失败，声明和活动摘要可用于判断原生 reload 前后的变化。[OpenWrt 原生观察验收](verification/openwrt-native-observation-2026-11-25.json)

使用 `node-openwrt-inspect --fw4-lease FILE` 核对已登记的转发租约。私有 JSON 提供 `leaseId` 和 `networkInterface`。节点核对 netifd 接口、UCI 命名 include、受保护片段和活动 forward 链首条跳转，分别报告声明和活动链摘要。已声明卸载或活动 flowtable 的设备返回 `unsupported-capability`。[OpenWrt fw4 租约验收](verification/openwrt-native-fw4-lease-2026-11-25.json)

新租约可通过 `node-openwrt-lease-prepare --request FILE` 生成预检过的两个中性 include，私有请求提供 `scope` 和 `lease`。保存提案后，`--check-prepared FILE` 在原生 UCI 提交前重新核对基线。操作者按提案放置片段、提交 UCI 并重载防火墙后，`--registered FILE` 核对已激活的挂接、原生规则及顺序，并导出编译能力。[OpenWrt 原生租约登记验收](verification/openwrt-fw4-lease-registration-2026-11-26.json)

`switchyard node-openwrt-prepare --plan FILE` 可预检租约上的双栈源阻断。计划提供 `schemaVersion` 值 `switchyard.openwrt-fw4-forward-block.v1`、同一 `lease`、冻结的 `expected` 和按地址递增的无重叠 `sourcePrefixes`。`expected` 包含 `l3Device`、`networkSha256`、`firewallSha256`、`definitionsSha256`、`forwardJumpSha256` 和 `activeChainSha256`。命令在内存生成 fw4 候选并调用 nftables check，返回候选及前置摘要，保持声明和活动规则。[OpenWrt 双栈原生预检验收](verification/openwrt-fw4-block-prepare-2026-11-26.json)

OpenWrt 双栈源阻断支持 `switchyard.openwrt-block.release.v1` 编译和正式发布。`switchyard.openwrt-fw4-capabilities.v1` 的 `nodes` 记录提供 `nodeId`、`namespaceId`、`ownerTenant`、`systemVersion`、`target`、`lease` 和 `expected`。仅支持 OpenWrt 25.12.6 x86/64 的指定入口全阻断计划。`explain-plan` 可依据 PlanHash 查询指定入口角色的原生链和规则序号。[OpenWrt 编译及正式领取验收](verification/openwrt-fw4-block-release-2026-11-26.json)

为已发布的 OpenWrt 阻断计划运行 `authorize-block` 时，在许可内提供发布字段及 `platform: "openwrt-fw4"` 和 `inputGeneration`。节点通过 `switchyard node-openwrt-plan --config FILE` 领取作用域计划，或通过 `switchyard node-openwrt-prepare --config FILE` 在领取后直接做原生预检。配置提供 `authority`、`scope`、`lease` 和 `operationId`。节点证书可读本作用域的 `initial-block`、`initial-block-artifact`、该操作索引、资源当前指针、输入代次及权威镜像。[OpenWrt 编译及正式领取验收](verification/openwrt-fw4-block-release-2026-11-26.json)

在已有专用 UCI 挂接的节点上，将二进制安装到 `/usr/sbin/switchyard`，将 [procd 服务](internal/platform/openwrt/native/switchyard_fw4) 以 `0755` 安装到 `/etc/init.d/switchyard_fw4`，执行 `enable` 和 `start`。运行 `switchyard node-openwrt-apply --config FILE --management MANAGEMENT_FILE` 执行正式首次写入。管理文件提供独立的 netifd `networkInterface`、`source`、`endpoint`、`tlsName`、`caPem` 和 `peerKeySha256`。节点先保存本批声明前态，再更新租用片段和调用原生 fw4，管理连通和实际活动链均通过后才输出安装结果。procd 使用本地持久记录恢复仍属于该批的片段。[真实 OpenWrt 原生安装与恢复验收](verification/openwrt-fw4-native-apply-2026-11-26.json)

给安装命令追加 `--sign-key FILE` 可从已核对的原生安装生成签名回执。签名文件为独立权威为该作用域登记的 Ed25519 种子。将命令输出持久保存，再通过 `switchyard node-openwrt-report --config RECEIVER_FILE --receipt SIGNED_FILE` 上报 Work。接收端使用 `address`、`caPem`、`clientCertFile`、`clientKeyFile` 和可选 `tlsServerName`，并通过 `routedReceiptNodes` 绑定客户端证书作用域。Work 在精确签名收录后显示确认，两个副本可确认同一回执的重试。[OpenWrt 签名 Work 回执验收](verification/openwrt-fw4-work-receipt-2026-11-26.json)

更新同一 OpenWrt 租约前，保留最近已由 Work 确认的签名回执，执行 `node-openwrt-inspect --fw4-lease FILE` 采集当前原生前置状态。登记更高输入代次，在该能力节点加入 `previousReceiptSha256`，即原签名回执单行 JSON 去掉末尾换行后的 SHA-256。更新提供完整的新受管源。删除本租约的阻断规则时提供 `remove: true`，并从清单移除本作用域的受管源。删除后保留中性链和既有 UCI 挂接，流量回到原生规则求值。

按原资源的当前修订预览并提交目标。后继 `authorize-block` 许可增加 `previousRevision`，固定最近实际确认的修订，同时指定新的 `targetRevision` 和 Work。节点私有配置增加同一 `targetRevision`，读取原先的作用域操作索引、当前指针、输入围栏及镜像，并将两个安装键替换为 `initial-block-successor/<revision>` 与 `initial-block-successor/<revision>-artifact`。节点走相同的预检、应用、签名和上报入口。失败后以本地日志和原生状态为准核对回退，Work 保留上次确认。若相同对象被外部修改，节点保留冲突现场并停止写入，由运维核对本地日志及规则。旧许可随目标或输入推进失效，历史回执仍可重放。[同租约更新、删除与故障恢复验收](verification/openwrt-fw4-successor-2026-12-01.json)

真实 OpenWrt 来宾整机重启后，原生启动加载已确认的声明和 procd 服务。netifd 接口实际 down/up 并重载 fw4 后，双栈阻断声明及挂接仍可核对。未确认批次在新启动代次恢复本批原片段，保留独立 UCI 编辑。[OpenWrt 整机重启和接口循环验收](verification/openwrt-fw4-native-reboot-2026-11-26.json)

OpenWrt 的 procd 服务持续核对已确认策略的网桥绑定、受管声明和活动规则。实际网桥被移除时报告未知，改绑或受管声明发生外部修改时报出冲突，恢复原配置后再次核对。[OpenWrt 设备重建和原生状态验收](verification/openwrt-native-fw4-health-2026-11-26.json)

`switchyard node-openwrt-inspect --routed-lease FILE` 只读核对现有 OpenWrt 专用路由表及下一跳。私有配置包含 `forward` 转发租约、`egressNetwork` 及 `native` 的根网络命名空间、入口/出口、mark/mask、表、两条规则优先级和探测流。每个使用的地址族提供 `ipv4` 或 `ipv6` 下已提交的 `lookup`、`terminal`、`route` UCI 命名节。暂存编辑、内核或声明失配时拒绝输出。输出 `routingSha256` 可在候选装载前后比较同一份路由证明。[路由租约原生核验](verification/openwrt-routed-lease-2026-12-01.json) · [原生平台规范](spec/modules/linux/design.yaml)

提供 `reply.ipv4` 或 `reply.ipv6` 时，应为每个探测地址族登记入口的直连前缀。检查交换探测流的源与目的，从原出口做无标记回程 FIB 查询，要求主表选中原入口且前缀精确吻合。成功的 `replySha256` 也纳入 `pathSha256`，供候选预检复核。此证据覆盖当前路由器的回程选择。[原生回程核验](verification/openwrt-routed-reply-2026-12-01.json)

`switchyard node-openwrt-prepare --routed-plan FILE` 为已登记的 prerouting 和 forward 挂接生成并预检同一份 fw4 候选。输入包括原 `lease`、观察返回的 `pathSha256` 和覆盖每个探测源的 `sources`。候选只给匹配的源和目的打标，核对出口和下一跳后交还原生防火墙处理，丢弃其余受管源的转发流量。命令返回候选摘要，运行期间不写入规则。[原生预检联测](verification/openwrt-routed-preflight-2026-12-01.json) · [原生平台规范](spec/modules/linux/design.yaml)

`switchyard node-openwrt-inspect --routed-program FILE` 接收预检结果中的 `program` 对象。它核对已装载的 fw4 声明、两个挂接和活动链的规则顺序及具体表达式。输出的活动链摘要忽略计数器和内核 handle，可在原生重载后比较。隔离镜像已用真实双栈流量验证下一跳选择、原生 ACL 和路由落空阻断。用 `--routed-lease` 查询当前 FIB。[原生活动链与报文联测](verification/openwrt-routed-packets-2026-12-01.json) · [原生平台规范](spec/modules/linux/design.yaml)

OpenWrt 路由发布使用 `switchyard.openwrt-routed-capabilities.v1`。登记单个根租约的预检结果、租户和节点范围、已验证出口标识和前一阻断回执摘要，再通过同一策略资源的预览与提交生成 Work。当前支持默认阻断、一个出口、每地址族至多一组精确主机对。中央 Work 保留上一签名确认，当前目标等待路由回执。[双控制面发布联测](verification/openwrt-routed-release-2026-12-01.json) · [原生平台规范](spec/modules/linux/design.yaml)

预留分类挂接时，在阻断能力中设置 `neutralClassifier: true`，完成阻断发布和签名确认后再登记 `swy_<lease>_pre`。阻断发布包含空分类链，登记挂接保留相同声明摘要。路由预览和提交核对同租约、同策略资源的上一签名确认，提交事务同时比较回执历史。[签名基线联测](verification/openwrt-routed-predecessor-2026-12-01.json) · [原生平台规范](spec/modules/linux/design.yaml)

路由 Work 发布后，操作员可用 `authorize-block` 发放 `platform: openwrt-fw4-routed` 的作用域许可。节点用 `switchyard node-openwrt-plan --routed --config FILE` 读取，私有配置应包含对应的 `operationId`、`targetRevision` 和租约。返回许可、该节点所需的计划和已签名前序回执。[节点许可联测](verification/openwrt-routed-assignment-2026-12-01.json) · [原生平台规范](spec/modules/linux/design.yaml)

`switchyard node-openwrt-apply --config FILE --management FILE --routed-lease FILE` 使用上述节点配置、独立管理链路和同一份私有路由租约安装候选。节点先核对已签名前序并写入本地日志，再替换自己的 fw4 声明。成功后复核两个挂接、活动规则、去回程及管理连接，精确重试返回原结果。失败时恢复已签名阻断或报告冲突。安装命令加 `--sign-key FILE` 输出签名回执，再用 `switchyard node-openwrt-report --routed --config FILE --receipt FILE` 向 Work 提交。Work 确认后可读取签名对应的修订和摘要。[原生安装与补偿联测](verification/openwrt-routed-activation-2026-12-01.json) · [双副本签名回执联测](verification/openwrt-routed-receipt-2026-12-01.json) · [原生平台规范](spec/modules/linux/design.yaml)

原生联测覆盖了安装后管理 TCP 失联时的阻断恢复、出口端口下线及 netifd 恢复。既有双栈连接可跨普通 fw4 重载继续收发。专用表与终止规则撤除后，下一跳保护阻断受管连接，独立连接继续走可用主表。[失联、链路与既有连接联测](verification/openwrt-routed-lifecycle-2026-12-01.json)

原生联测也覆盖了节点在候选已装载、尚未确认时的整机重启。procd 恢复了签名前序的声明及活动规则，恢复后的双栈报文和两个 Work 副本均与前序一致。[未确认路由整机重启联测](verification/openwrt-routed-reboot-2026-12-01.json)

两个独立 Linux 端点以实际 TCP 通过签名 OpenWrt 路由器。正式安装后，双栈受管源被丢弃，独立源仍能访问允许服务且继续被原生规则拒绝访问另一个实际服务。来宾计数器确认报文命中受管链。[OpenWrt 真实双栈报文验收](verification/openwrt-fw4-native-packets-2026-11-26.json)

真实路由器通过 UCI 提交独立规则，使用原生防火墙服务重载，并由 ubus 和活跃规则核对结果。节点重读同一安装记录，变更前建立的独立双栈 TCP 连接继续通信，受管连接在同一套接字上被阻断。[OpenWrt UCI 应用与已有连接验收](verification/openwrt-uci-native-apply-2026-11-26.json)

附加兼容性验证使用真实 Chromium 登录 LuCI，在 Traffic Rules 修改独立规则并完成 Save & Apply 和确认，检查相同的回读及既有连接行为。[OpenWrt LuCI 共存与已有连接验证](verification/openwrt-luci-native-apply-2026-11-26.json)

同一命令还接受 Linux 路由的 capabilities 和 inventory 编码。v1 支持精确主机地址，v2 增加 TCP、UDP 和目的端口闭区间，v3 支持目的网段，v4 支持已归属的源前缀，v5 根据明确的冻结状态按顺序选择出口，v6 支持冻结路径中的既有下游一对一 SNAT 和精确逆向还原。节点核对完整地址区间的前向与回程，并检查已跳过出口的原生专用路由表。各版本输出防护与入口分类制品及 PlanHash。[固定主机路由编译验收](verification/linux-host-route-compile-2026-11-25.json) · [传输层路由隔离验收](verification/linux-routed-transport-2026-11-25.json) · [目的网段安装验收](verification/linux-routed-destination-range-2026-11-25.json) · [源前缀安装验收](verification/linux-routed-source-range-2026-11-25.json) · [有序出口验收](verification/linux-routed-egress-choice-2026-11-25.json) · [既有下游 SNAT 验收](verification/linux-existing-snat-2026-11-25.json)

Linux 节点可通过 `switchyard node-prepare --config NODE_CONFIG --plan PLAN_JSON` 验证编译器的原始输出以及实际 nftables 挂接。私有配置包含 `nftPath`、预期 `planHash` 和 `lease`，租约字段与[本地隔离示例](internal/integration/linux/test_block_isolated.sh)一致。准备操作只检查计划、基础规则集及内核 generation。[节点准备隔离验证](verification/linux-node-preparation-2026-11-25.json)

首次 Linux 阻断安装由受保护的 `switchyard authorize-block --config OPERATOR_CONFIG --permit PERMIT_JSON` 固定短期许可。节点用 `switchyard node-apply --config NODE_CONFIG --plan PLAN_JSON` 检查活动权威、安装并回读。节点配置增加只读 `authority`、`operationId` 和独占的私有 `journalDir`。当前每个租户、节点和命名空间只支持一个首次阻断许可。[授权及崩溃恢复隔离验证](verification/linux-node-activation-2026-11-25.json)

对正式控制面发布的阻断计划，在同一许可内填写 Work 的 `releaseResourceId`、`releaseWorkId`、`targetRevision` 和 `artifactDigest`。节点运行 `switchyard node-apply --config NODE_CONFIG` 从权威取回制品，并返回已回读的 Work ID 和目标版本。节点证书的意图读取权限须覆盖本次许可、操作索引、对应资源的当前指针、精确发布键和活动权威镜像。新版本发布后，旧许可停止激活，已安装数据面保留到后续协调。进入维护后，`switchyard node-inspect --config NODE_CONFIG` 可从精确检查点和封存发布重建本地水位。[正式发布到隔离内核的验收](verification/published-linux-block-2026-11-25.json)

外置大制品需要在 `authorize-block` 的运维配置中提供 `releaseObjects`。授权会将单节点的制品和全局 PlanHash 证明与许可一起持久化。节点证书还需读取本作用域的 `initial-block-artifact` 键，接管时在恢复集群读取同一许可和制品键。节点通过 etcd 领用，无需 S3 凭据。[外置发布的节点领用验证](verification/scoped-s3-block-2026-11-25.json)

首次签发的 `initialHead.recoverySigners` 可以为每个受管作用域固定 Ed25519 公钥。记录包含 `scope` 中的 `tenantId`、`nodeId`、`namespaceId` 以及无填充 Base64URL 编码的 `ed25519PublicKey`，按编码后的作用域键顺序排列。封存后，用含 `etcd`、`recoveryAuthority` 和 `recoveryId` 的配置运行 `prepare-node-recovery`。更换轮次时附上 `previousRecoveryId`。节点执行 `node-inspect --config NODE_CONFIG --recovery-id ID --sign-key SEED_FILE` 读回并签名，密钥文件为节点独占的 32 字节 Ed25519 seed。运维使用 `record-node-recovery --config RECOVERY_CONFIG --proof PROOF_JSON` 收录回执，再运行 `confirm-node-recovery --config RECOVERY_CONFIG` 核对登记集合。节点额外需要独立权威的当前轮次及自身挑战键读权限。[签名水位隔离验收](verification/node-recovery-signatures-2026-11-25.json)

封存检查点留存后，节点用相同配置和计划运行 `switchyard node-inspect --config NODE_CONFIG --plan PLAN_JSON`。节点凭据须能读取该代次的独立检查点、旧意图镜像和本节点的许可记录。命令将检查点、已确认本地日志与当前 nftables 规则核对后输出首次阻断的观察结论。该记录仅覆盖单机原生核对；中央水位验签与恢复握手见[签名水位隔离验收](verification/node-recovery-signatures-2026-11-25.json)、[节点接管隔离验证](verification/recovery-node-takeover-2026-11-25.json)及[双平台原生接管验收](verification/mixed-native-takeover-2026-12-01.json)。[节点原生核对记录](verification/linux-node-inspection-2026-11-25.json)

在同一隔离拓扑中，分别失去意图集群和独立恢复集群的多数派时，新许可和操作重放拒绝执行，已安装阻断与其他租户转发持续。多数派恢复后复用原许可操作键核对结果。[双集群与双栈联测](verification/linux-native-quorum-2026-11-25.json)

首次签发可在 `initialHead.routedSigners` 按编码后的租户、节点和命名空间登记独立 Ed25519 公钥，字段与 `recoverySigners` 一致。Linux 节点用 `switchyard node-routed-apply --config NODE_CONFIG --sign-key SEED_FILE` 安装或复核本地结果并输出签名回执。正式 `serve` 可在 `routedReceiptNodes` 配置 `certificateSha256` 和 `scope`（`tenantId`、`nodeId`、`namespaceId`），通过 Work mTLS gRPC 的 `RoutedReceiptService` 收录。运维也可用 `switchyard record-routed-receipt --config OPERATOR_CONFIG --receipt RECEIPT_FILE`。响应丢失后可精确重试。[隔离签名与收录验收](verification/routed-installation-receipts-2026-11-25.json) · [正式 mTLS 收录验收](verification/routed-receipt-service-2026-11-25.json)

`switchyard node-routed-watch --config FILE` 启动 Linux 常驻节点。配置复用安装入口的 `authority`、原生 `leases`、`journalDirectory`、`nftPath` 和 `returnTable`，使用 `scope`、`egressLeases` 与 `signingKey` 约束作用域，并在 `receipt` 配置正式 Work gRPC 的 `address`、`caPem`、`clientCertFile` 和 `clientKeyFile`。节点以只读权限发现许可，自动安装并先持久保存签名回执。许可过期后可用原签名核实已收录的历史。由正式接收端确认后，节点输出 `confirmed` 事件。[节点中断与压缩恢复验收](verification/routed-node-watch-2026-11-25.json) · [回执过期后重放验收](verification/routed-durable-receipt-2026-11-25.json)

节点持续回读已确认的本地程序。受管链或挂接出现稳定差异时，输出 `conflicted` 并暂停该作用域执行。使用同一私有配置运行 `switchyard node-routed-observe --config FILE` 可立即核对本机。停止外部写入并恢复原生状态后，运行 `switchyard node-routed-resume --config FILE`，由节点核对原规则、挂接和路径后解除本地暂停。[本地冲突与恢复验收](verification/linux-routed-local-conflict-2026-11-25.json)

常驻节点通过原有 mTLS 回执连接报告签名冲突。控制面撤销受影响节点的就绪证明，拒绝依赖它的新上游许可，并在安装记录中显示冲突原因和最后确认版本。显式恢复后，同一目标也需要新 fence 和原生确认，才恢复准入。[签名冲突与跨节点准入验收](verification/routed-central-conflict-2026-11-25.json)

为已有跨节点依赖的 Linux 上游配置 `dependencyConflictHold: true`，并向其只读 etcd 身份授予计划直接或传递依赖的精确 `routed-conflict` 键读取权限。节点证实当前目标的下游签名冲突后，在既有防护链阻断受管源，同时报告 `dependency-held`。控制面断线时保留已有防护状态。下游恢复后，同一目标通过新 fence 及原生回读恢复上游放行。[已激活上游补偿验收](verification/linux-routed-dependency-hold-2026-11-25.json)

混合计划的 Linux 节点还需读获授权 OPNsense 依赖作用域中的 `opnsense-ready/<epoch>`、`opnsense-conflict/<epoch>` 及该活动冲突键下的 `history/` 前缀。权限随依赖作用域和权威代次授予，覆盖尚未写入的键及未来签名历史。OPNsense 观察到同一受管规则稳定漂移时签名报告。Work 保留已确认修订并显示活动冲突，更新原生就绪后解除冲突。[OPNsense 原生冲突和混合依赖验收](verification/mixed-opnsense-conflict-2026-11-26.json)

处于稳定防护的 Linux 节点可直接安装新发布。协调器以最近确认的原始版本为基线，替换该目标未确认的续签。上游在新版下游签名确认及本机切换完成前保持受管源阻断。[防护中切换新版验收](verification/linux-routed-held-upgrade-2026-11-25.json)

如果旧恢复写入后尚未来得及确认，节点会先核对当前原生规则确属旧版本，再重新阻断受管源并切换新版。[恢复写后中断与新版切换验收](verification/linux-routed-restore-supersession-2026-11-25.json)

正式 `serve` 可在 `routedCoordinator` 列出自动协调的 `tenantId` 和 `resourceId`。它从已发布 Work 恢复目标，按实际签名依赖签发许可。自动操作的只读权限授予各节点自身的 `routed-current` 键和 `routed-operations/` 前缀，并按已授权拓扑授予所需 `routed-ready` 依赖键和资源当前指针。节点回执由 `routedReceiptNodes` 配置的正式接收端收录。[双副本与串行双节点验收](verification/routed-automatic-coordination-2026-11-25.json) · [自动后续版本与回滚验收](verification/routed-automatic-versions-2026-11-25.json)

同一发布的上游入口须等下游原生回执收录后才可获取有效许可。上游证书按计划增加对应依赖作用域的 `routed-ready` 小摘要键只读权限。下游重新分派会使现有上游许可失效。收到新下游确认后，通过递增上游 fence 重新签发许可。[两节点串行双栈验收](verification/routed-cross-node-dependencies-2026-11-25.json)

`switchyard node-route-inspect --config ROUTE_CONFIG` 只读核对 Linux 节点的可信命名空间、已租用的 RPDB 选表与终止规则以及指定报文的 BIRD 默认下一跳。报文可加 `destinationLast`，令检查覆盖从 `destination` 到该地址的闭区间。区间内更具体的路由、本机目的、多下一跳或读取期间变化会使核验失败。配置格式见[真实双栈样例](internal/integration/linux/test_bird_route_isolated.sh)。[BIRD 原生验证](verification/linux-bird-route-2026-11-25.json) · [目的地址范围验收](verification/linux-native-route-range-2026-11-25.json)

`switchyard node-wireguard-inspect --config FILE` 只读核对指定命名空间的内核 WireGuard 接口、MTU、双方公开密钥摘要、本侧观察到的对端 UDP 端点及 AllowedIPs。私有配置提供 `namespaceDevice`、`namespaceInode`、`interface`、`peerPublicKeySha256` 和 `destinations`。指定前缀须完整被该 peer 覆盖，且与其他 peer 不相交。[真实 WireGuard 双端观察](verification/linux-wireguard-observation-2026-11-25.json)

`node-route-inspect` 可用 `wireGuard` 固定对端公开密钥摘要、`endpoint`、`mtu` 和 `routeProtocol`。该模式核对选表与终止规则，以及每族无网关的精确主机路由。报文仍提供源和目的地址。真实隔离验证包含绑定静态路由、错误网关及撤销路由。[WireGuard 直连选路与真实转发](verification/linux-wireguard-direct-fib-2026-11-25.json)

`switchyard.linux-host.release.v7` 将已有直连 WireGuard 的精确主机路由、双端路径见证及本地节点防护纳入同一 PlanHash。真实签名来宾导出冻结输入，两个正式 `serve` 副本发布 Work。同一在线来宾通过双 mTLS 权威领用，以 `node-routed-apply` 激活并签名。中心确认后两个副本均报告已确认修订。验收覆盖实际双栈报文、错误下一跳、前缀撤销及响应丢失后的重试。跨节点故障联测仍待完成。[WireGuard 原生编译](verification/linux-wireguard-compiled-program-2026-11-25.json) · [正式发布与下发](verification/linux-wireguard-live-work-2026-11-25.json)

`switchyard.linux-host.release.v8` 增加直连 WireGuard 的双栈源和目的闭区间。节点快照须明确声明 `wireGuardIntervals`，并提供双端 AllowedIPs、所选无网关前缀和完整回程。正式节点逐包比较实际目的与下一跳，拒绝区间内不一致的 FIB 或 peer 选择。该能力已在 Linux 6.18 签名来宾通过正式 Work 下发及回执验证。[v8 区间验收](verification/linux-wireguard-interval-work-2026-11-25.json)

直连 WireGuard 支持按声明顺序选择备用出口。发布绑定前序不可用出口的租约、peer 与专用选表，节点确认该表为空后才切换。未知状态拒绝发布，全部已知不可用时阻断受管流量。签名 Linux 来宾已实测通过四次正式发布完成主出口、独立备用、阻断和主出口恢复。[v8 备用出口验收](verification/linux-wireguard-standby-work-2026-11-25.json)

在 OPNsense 26.1.11_10 amd64 上运行 `switchyard node-opnsense-inspect --gateway NAME`，读取 FIB 数量、活动 PF 规则摘要、FRR 版本、DNS 能力、规则视图及原生网关清单。`gatewayListed` 为 `true` 表示清单列出该网关，为 `false` 表示确认缺失；无法读取清单时省略该字段。网关可达性需要独立验证。[OPNsense 隔离验证](verification/opnsense-observation-2026-11-25.json)

运行 `switchyard node-opnsense-inspect --return-destination IP` 可读取 FIB-0 当前回程前缀、原生设备和直连网关证据。若没有唯一原生选路或双轮观察不一致，命令拒绝输出。[双栈回程观察验收](verification/mixed-stage-compiler-2026-11-26.json)

追加 `--rule UUID --lease ID` 可读取现有受管规则的精确选择器、当前和候选网关以及活动 PF 摘要。规则归属、模型或实际 PF 核对失败时，命令拒绝输出证据。[受管规则隔离验证](verification/opnsense-scoped-observation-2026-11-25.json)

已核对的原生规则可与双向路径见证一起登记，用 `switchyard.opnsense-scoped.release.v1` 编译既有受管 pass 的网关变更。正式预览、提交及制品查询使用同一份 PlanHash。Work 在收到可信原生回执前显示安装未知。[IPv4 TCP 编译发布验收](verification/opnsense-scoped-release-2026-11-25.json) · [IPv6 UDP 来宾与发布验收](verification/opnsense-ipv6-udp-release-2026-11-25.json)

运维使用 `switchyard authorize-opnsense --config FILE --permit FILE` 将精确 UUID 租约和当前发布绑定到已登记的节点作用域。节点使用 `switchyard node-opnsense-plan --config FILE` 经作用域 mTLS 权限领取制品并核对全局 PlanHash。领取为只读操作，当前安装结果仍为未知。[正式签发与领取验收](verification/opnsense-scoped-assignment-2026-11-25.json)

`switchyard node-opnsense-prepare --config FILE` 使用同一节点配置，比对冻结的原生规则和当前 PF，在原生模型锁中核对本批网关，并以 `pfctl -nf` 检查内存中的候选配置。命令返回绑定发布的预检摘要。安装状态仍取决于实际激活和回执。[原生候选规则预检](verification/opnsense-gateway-preflight-2026-11-25.json) · [正式节点双栈联测](verification/opnsense-formal-node-2026-11-25.json)

追加 `--management FILE` 可核对独立管理路径。私有 JSON 指定 `device`、`source`、`endpoint`、`tlsName`、`caPem` 和 `peerKeySha256`。提供有效配置时，预检前后从指定源地址实测 TLS 连接，并要求原生路径和对端摘要一致。[管理路径故障与恢复联测](verification/opnsense-management-path-2026-11-25.json)

追加 `--verify-ingress-rules` 可核对受管主机的活动 PF 规则顺序。每条已授权精确规则必须位于对应主机的默认阻断前，且中间不能有可匹配该来源的放行路径。安装仍需核对已存在的连接状态。[原生入口规则与持久锁联测](verification/opnsense-ingress-boundary-2026-11-25.json)

OPNsense 节点的 `/conf` 及日志目录必须位于稳定的持久存储。FreeBSD 14.3/UFS 当前支持经内核核对的 VirtIO 写穿磁盘（`writecache_mode=0`；QEMU 配置 `cache=writethrough`），写回或未知存储拓扑会拒绝持久执行。

受控首次安装使用 `switchyard node-opnsense-apply --config NODE_CONFIG --management MANAGEMENT_FILE`。目标来宾需要注册 [Switchyard configd 动作](internal/platform/opnsense/native/actions_switchyard.conf)及[固定脚本](internal/platform/opnsense/native/scoped_filter.php)。节点核对正式 Work、网关租约、PF 活动顺序、现存状态和独立管理路径，由 configd 保存本批网关字段，调用 OPNsense 的 `filter reload` 并回读。隔离验证覆盖首次 IPv4 TCP 安装、相同操作重放、重载空操作后的本批恢复，以及原生重载期间杀死节点进程后的串行恢复。[原生安装验证](verification/opnsense-configd-apply-2026-11-25.json)

首次激活要求本地恢复服务持有执行租约。将交付二进制置于 `/usr/local/sbin/switchyard`，安装 [rc 服务](internal/platform/opnsense/native/switchyard_gateway)至 `/usr/local/etc/rc.d/switchyard_gateway`，安装[服务配置](internal/platform/opnsense/native/switchyard_gateway.rc.conf)至 `/etc/rc.conf.d/switchyard_gateway`，用 `service switchyard_gateway start` 启动。节点在写入前记录本批对象的精确前后态和确认期限。服务可在管理接口失联时从持久记录恢复本批原网关，并保留独立原生编辑。对同一受管对象的冲突修改会保留现场并记录 `conflict`。[离线恢复与原生并发修改验收](verification/opnsense-offline-recovery-2026-11-25.json)

节点在 `node-opnsense-apply` 追加 `--sign-key FILE` 可签名已核对的 PF 与管理路径，FILE 为本节点独占的 32 字节 Ed25519 seed，公钥登记在独立权威的 `routedSigners`。运维用 `switchyard record-opnsense-receipt --config OPERATOR_CONFIG --receipt FILE` 持久录入回执。中心核对当前授权、制品与输入代次，同一操作的响应未知时重试原回执。Work 按作用域显示等待、确认或未知。[原生签名确认验收](verification/opnsense-signed-receipt-2026-11-25.json)

`switchyard node-opnsense-observe --config NODE_CONFIG --management MANAGEMENT_FILE` 在已确认作用域读取当前网关、活动 PF、连接状态和独立管理路径。节点的 mTLS ACL 同时允许读取本操作的回执与本作用域的确认水位。读回保留原安装回执与本地声明。IPv4 TCP 来宾已实测原生 Web UI Apply 之后的读回、无关本地修改和受管对象漂移、许可到期及水位损坏。[原生 Web UI Apply 验收](verification/opnsense-native-apply-webui-2026-11-26.json)

观察入口可追加 `--sign-key FILE` 签署当前状态，运维使用 `switchyard record-opnsense-readiness --config OPERATOR_CONFIG --observation FILE` 收录。收录时核对原安装回执、当前发布及输入代次。真实来宾已验证签名收录、原样重试与过期拒绝。[签名就绪验收](verification/opnsense-probe-budget-2026-11-26.json)

OPNsense 节点通过 `switchyard node-opnsense-report --config RECEIVER_FILE --receipt FILE` 上报安装。将 `--receipt` 换为 `--readiness` 可上报当前签名观察。私有接收端配置包含 `address`、`caPem`、`clientCertFile`、`clientKeyFile`，以及需要指定 TLS 验证名称时的 `tlsServerName`。Work mTLS 监听通过 `routedReceiptNodes` 将客户端证书摘要绑定到精确作用域，再进行独立签名与许可核对。成功 ACK 丢失后，用原签名向另一个正式副本精确重试。[OPNsense 原生 Work mTLS 上报验收](verification/opnsense-work-report-2026-11-26.json) · [真实 ACK 丢失与重试验收](verification/opnsense-work-ack-loss-2026-11-30.json)

`switchyard node-opnsense-follow --config FILE` 在已运行本地 `switchyard_gateway` 恢复服务的设备上启动常驻节点。私有配置包含 `authority`、`scope`、`leases`、`management`、`signingKey` 和 `receipt`，其中 `receipt` 使用相同 Work mTLS 参数。只读节点权限覆盖自身的 `opnsense-current`、`opnsense-confirmed`、`opnsense-operations/` 与 `opnsense-receipts/`，以及该作用域领取制品所需的当前发布与依赖记录。节点在上报前持久保存签名原件，进程重启可重试同一回执，中心确认后定期重查原生状态并上报就绪。[常驻节点与自动签发验收](verification/opnsense-automatic-follow-2026-11-26.json)

首次领取同样需要读取本作用域的 `opnsense-confirmed`。首次许可早于节点启动过期时，协调器可为同一未确认制品续签递增的 fence。无本地日志的节点仅在确认水位不存在且实际原生前态精确匹配时执行。未知水位拒绝签发与领取。[OPNsense 首次许可续签验收](verification/opnsense-initial-permit-renewal-2026-11-26.json)

在同一权威代次安装紧邻的 OPNsense 后继修订时，先采集真实当前网关作为新输入，再提交新发布。后继许可填写上一已确认版本的 `expectedCurrentRevision` 和递增的 `nodeFence`。节点 ACL 要允许读取前序及当前操作的签名回执与共享确认水位。相同来宾已通过两次正式发布切换 IPv4 TCP 出口，保留独立原生规则，并从两个副本读取新的确认版本。[正式后继安装验收](verification/opnsense-successor-live-2026-11-26.json)

已确认的 IPv4 TCP 安装通过 OPNsense 整机重启验证，原生启动恢复持久规则和本地恢复服务，正式只读入口继续核对安装及管理路径。[整机重启验收](verification/opnsense-native-reboot-2026-11-26.json)

未签名的入口激活批次通过 QEMU 硬断电后同写层冷启动验收：原生服务在管理失联时恢复本批，受管对象被人工修改时保留冲突，独立 ACL 和真实报文符合预期。准备证明过期后两个 Work 副本显示未知且确认水位保持为零。[未签名批次断电恢复验收](verification/opnsense-unsigned-power-recovery-2026-11-30.json)

OPNsense 上游已实测依据 Linux 下游的真实签名冲突保护双栈管理流量，保留独立长连接；Linux 修复后仍保持保护，执行 `node-opnsense-change-guard --config FILE --management FILE --sign-key FILE --action resume` 经正式 Work 显式恢复。回程编译要求完整双向接入证明及精确 PF 阶段依赖；当前支持精确主机对。PF 保护窗口的整机和磁盘故障尚待验收（见 ICSM 任务 `icsm-1349`）。[双平台保护与长连接验收](verification/mixed-pf-upstream-guard-2026-11-30.json) · [本地签名执行器验证](verification/opnsense-route-guard-executor-2026-11-30.json)

## 开发文档

规范正文位于 YAML 的 `designDescriptions[].views[].description`，可直接阅读；对应 `requirements` 写明验收条件。当前规范以这些文件为唯一来源，历史由 Git 保存，不另维护阶段计划或 Markdown 设计副本。

| 文档 | 内容 |
| --- | --- |
| [系统架构与术语](spec/shared/architecture.yaml) | 产品边界、包含与引用关系、模块组成、公开接口 |
| [组件](spec/shared/components.yaml)、[接口](spec/shared/interfaces.yaml)、[关系视图](spec/shared/views.yaml) | 模块责任、调用合同、数据交换和功能分配 |
| [设计决策](spec/shared/decisions.yaml) | 技术选型、复用方案、备选及取舍 |
| [资源发现与接入角色](spec/modules/inventory/design.yaml) | 原生名称、别名、稳定身份、可见性边界 |
| [策略包与规则语义](spec/modules/policy/design.yaml) | 规则顺序、默认/分流出口、备选、连接处理 |
| [核心计算器](spec/modules/compiler/design.yaml) | 固定输入、确定性计划、路径验证和解释 |
| [分布式协调](spec/modules/coordination/design.yaml) | etcd 权威、版本、fencing、故障恢复、漂移处理 |
| [Linux/OpenWrt](spec/modules/linux/design.yaml) | nft/RPDB/BIRD 集成、所有权、重载及防泄漏 |
| [OPNsense](spec/modules/opnsense/design.yaml) | PF 路由、ACL、原生 API、FRR 与保存点 |
| [规则源与 DNS](spec/modules/rule-sources/design.yaml) | 现有规则导入、快照、解析集合和更新边界 |
| [API 与安全](spec/modules/api-security/design.yaml) | 类型化协议、并发、租户隔离、授权与审计 |
| [管理控制台](spec/modules/console/design.yaml) | 框架、信息结构、表格表单和真实安装状态 |
| [部署与性能](spec/modules/operations/design.yaml) | Kubernetes/k3s、多点部署、性能基线及观测 |
| [工程与 Git](spec/modules/engineering/design.yaml) | 模块依赖、版本管理、开发工作流及交付要求 |
| [验证规范](spec/modules/verification/design.yaml) | 原生平台测试、故障注入和发布判据 |
| [环境观察](spec/environment/baseline.yaml) | 已有设备的版本及限制；不等于产品兼容认证 |

## 项目内 ICSM

[ICSM](https://github.com/linull24/icsm) 是私有上游，当前固定为 `0.2.0` / `f790000e97e8403abc29fc02b6bae68bcc40c0c5`。`tools/icsm` 为 Git 子模块，技能安装在 [.agents/skills/icsm](.agents/skills/icsm/SKILL.md)，来源见 [工具锁文件](tools/icsm.lock.json)。没有安装全局技能或全局 MCP。

开发环境需要 Go 1.26 或更新版本、Git、Node.js 24、npm 12、make，以及读取该私有上游的 GitHub 身份。克隆本仓库后执行：

```sh
make bootstrap
make check
make mcp-smoke
./tools/icsm-cli status --json
./tools/icsm-cli todo --no-claim --json
```

`bootstrap` 初始化锁定的子模块、安装其锁文件依赖并构建工具，同时安装登录界面的锁定依赖；不初始化或覆盖现有规范。不要在日常使用中重复运行 `icsm init --force`。

[.mcp.json](.mcp.json) 提供项目内 MCP；[.codex/config.toml](.codex/config.toml) 提供 Codex 项目配置。客户端从本项目打开并加载项目配置后生效；新安装的技能在下一次加载项目技能时可用。MCP 默认只读，已授权写会话才向 MCP 进程传入 `ICSM_MCP_ALLOW_WRITE=1`。CLI 也是完整公开接口，不依赖 MCP 是否已被当前会话加载。

开发修改后的操作：

```sh
./tools/icsm-cli validate --json
./tools/icsm-cli --dry-run --json
./tools/icsm-cli --no-commit --json
git diff --check
git diff
```

`--dry-run` 退出码 `4` 表示存在待物化工作，不是 schema 校验失败。执行 reconcile 会按实际规范生成任务和 Gate，不能为了得到空列表删除它们。任务使用 CLI 生命周期命令；不手改任务状态。统一审阅后使用用户 Git 身份提交，不让工具后台自动提交。

## 仓库状态

本地仓库独立于网络运维笔记。按项目负责人要求，远端仓库由其后续创建；本次不设置 origin、不推送、不配置服务器分支保护。连接远端后应启用 PR 审核与必需检查；当前只提供本地验证入口。

`make check` 验证 Go 格式、静态检查与单元测试、登录界面的单元测试、类型检查和构建、API 生成物一致性，以及规范、工具固定版本、技能一致性、文档链接和常见凭据模式；`make mcp-smoke` 验证 MCP 握手和实际工作区。这些检查不证明端到端路由能力或性能已经完成。

`make api-generate` 从[接入角色](api/switchyard/v1/inventory.proto)、[当前意图](api/switchyard/v1/current_intent.proto)、[意图提交](api/switchyard/v1/release.proto)、[预览](api/switchyard/v1/preview.proto)、[角色绑定](api/switchyard/v1/role_binding.proto)、[对象库](api/switchyard/v1/object_library.proto)、[稳定出口](api/switchyard/v1/egress_target.proto)和[工作记录查询](api/switchyard/v1/work.proto) Protobuf 契约生成 Go 消息、gRPC 与 HTTP 服务/客户端绑定和 [OpenAPI](api/openapi.yaml)；`make api-check` 重生成并比较。生成链固定 Go 工具链、protoc 和插件版本，首次执行需要网络、`curl`、`unzip` 和 `sha256sum`，当前只验证 Linux x86_64。生成器在用户缓存准备工具。正式 `serve` 已通过真实依赖验证同源 HTTP 和 mTLS gRPC。路由发布的 Work 还提供 `routedInstallation`、当前期望修订及各节点的签名确认和原生回读摘要。查询参数只承载资源 ID。[多节点 Work 隔离验收](verification/routed-work-status-2026-11-25.json)

受限 gRPC 提交入口在业务处理前拒绝重复或不合法的 wire 字段；grpc-go 当前将这类解码错误返回为 `Internal`，并不会调用提交服务。

OpenAPI 后处理器从 Protobuf descriptor 核对必填标注，并补充资源 ID、意图提交前置条件等约束；协议标注和 OpenAPI 本身不会执行校验，处理器仍需实际验证。

本次全新克隆的 [验证记录](verification/bootstrap-2026-11-22.json) 与 [适用范围](spec/environment/tooling-evidence.yaml) 已入库。
