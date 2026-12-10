# 交付状态与已知限制

[English](../en/status.md) | 简体中文

本文列出 Switchyard 当前已交付的能力、各项验收的适用范围，以及已知限制。安装与升级步骤见 [deployment.md](deployment.md)，恢复流程见 [recovery.md](recovery.md)。

## 状态判定方式

以下状态以仓库内 `verification/` 目录的验收记录为准。证据未给出明确通过结论、或全量验收仍在重跑的能力，不作为已交付能力列出。每条记录都限定环境与适用范围；文档校验通过不等于路由、隔离、故障恢复或吞吐测试通过。

## 已交付能力

### 平台与清单

- Linux、OpenWrt、OPNsense 原生清单采集、接口身份确认及授权汇总查询已提供正式接口。
  证据：[Linux 原生清单](../../verification/inventory-native-2026-12-01.json) · [接口确认 API](../../verification/interface-confirmation-api-2026-12-01.json) · [清单汇总](../../verification/inventory-catalog-2026-12-01.json) · [OpenWrt 清单](../../verification/openwrt-inventory-serve-2026-12-01.json) · [OPNsense 清单](../../verification/opnsense-inventory-serve-2026-12-01.json)
- 已登记客户端可在 Linux、OpenWrt、OPNsense 上完成原生发现与接线。
  证据：[已登记客户端发现](../../verification/enrolled-client-discovery-2026-12-02.json)
- Linux 节点受管阻断可在明确作用域内执行。
  证据：[Linux 阻断范围](../../verification/linux-block-scope-2026-12-01.json)
- OpenWrt 已提供同租户受管声明的后继更新/删除及受控路由出口安装。
  证据：[OpenWrt 声明后继](../../verification/openwrt-fw4-successor-2026-12-01.json) · [OpenWrt 路由激活](../../verification/openwrt-routed-activation-2026-12-01.json)
- OPNsense 发布可携带经授权的 DNS 策略投影。
  证据：[DNS 策略投影](../../verification/opnsense-dns-policy-projection-2026-12-03.json)

### 角色绑定

- 角色绑定已提供核心模型、正式预览/提交 API、原生安装与自动协调。
  证据：[绑定核心](../../verification/role-binding-core-2026-12-01.json) · [正式绑定 API](../../verification/role-binding-api-2026-12-01.json) · [原生安装](../../verification/role-binding-installation-2026-12-01.json) · [自动协调](../../verification/role-binding-coordination-2026-12-01.json)
- 角色绑定与提交操作可产生授权审计事件。
  证据：[审计事件](../../verification/audit-events-2026-12-01.json)

### 对象与出口

- 地址对象组与稳定出口已提供正式 API。
  证据：[对象库 API](../../verification/object-library-api-2026-12-01.json) · [稳定出口 API](../../verification/egress-target-api-2026-12-01.json) · [对象选择分组](../../verification/object-selection-groups-2026-12-03.json)

### 路由、接管与恢复

- 新独立权威下的双平台原生接管、旧实例隔离及接管后发布已验证。
  证据：[双平台接管](../../verification/mixed-native-takeover-2026-12-01.json) · [旧意图库源证明](../../verification/mixed-native-recovery-source-2026-12-01.json) · [接管后发布](../../verification/mixed-recovered-publication-2026-12-01.json)
- PF 续代节点已验证本地受控退役恢复与激活失败后的签报补报。
  证据：[PF 本地退役恢复](../../verification/pf-scope-retirement-local-2026-12-05.json) · [PF 激活失败补报](../../verification/pf-activation-failure-replay-2026-12-05.json)
- PF 退役后的跨站策略改绑已通过验收：退役作用域引用被拒绝，显式选择后新 PF 可绑定到同一对端，原生安装确认且实际流量使用新 PF。
  证据：[PF 退役后改绑](../../verification/pf-retired-scope-rebind-2026-12-05.json) · [交付 B 退役改绑复验](../../verification/delivery-b-retire-rebind-2026-12-06.json)

### 晴轨控制台

- 晴轨控制台已接入真实服务。角色、对象、出口、策略、安装记录及冲突修复的真实浏览器流程通过，视觉放行经独立评审。角色和接口清单使用真实 mTLS 上报的签名合成观察；当前可提交范围为 Linux 整接口 `all-block`。审计接口尚无时间戳和跨资源筛选；账户与授权的浏览器写接口缺失时，控制台保持只读。
  证据：[前端验收记录](../../verification/console-clear-track-full-frontend-2026-12-01.json)
- 控制台已提供接入角色、节点接口清单与身份确认界面。
  证据：[清单控制台](../../verification/inventory-console-2026-12-01.json)
- 控制台协议字段以 [Protobuf](../../api/switchyard/v1) 和 [OpenAPI](../../api/openapi.yaml) 为准。

### 规模与联合验收

- 后端已完成集群部署与滚动演练、20 节点 1000 角色稳态基线和同一控制面三平台 GNS3 联合验收。
  - Kubernetes 与 k3s 演练均完成三个 Deployment 的实际滚动、etcd 少数成员故障后的多数派读写和恢复；外部 Linux 网关在演练期间通过 136 轮双栈报文及受管链摘要核对。
  - 20 节点 1000 角色稳态测量在固定物理宿主和 20 台 QEMU Linux 来宾中完成，四轮产品吞吐相对原生基线为 104.32%，达到 95% 门槛。
  - 三平台联合验收覆盖 Linux、OPNsense 共用混合 Work 和 OpenWrt 独立 Work 的签名、原生安装、故障阻断与恢复。

  证据：[集群部署与滚动演练](../../verification/operations-kubernetes-k3s-2026-12-01.json) · [20 节点 1000 角色稳态基线](../../verification/routed-scale-steady-measurement-2026-12-01.json) · [同一控制面三平台 GNS3 联合验收](../../verification/final-gns3-topology-2026-12-01.json)
- [个人网络 GNS3 验收](../../spec/modules/verification/design.yaml)已覆盖原始十五客户端目标：22 台虚拟机保持运行，正式控制面与浏览器识别 10 个 LAN 与 5 个 WireGuard 客户端；两侧的直出、代理、分流及跨站家宽策略完成正式提交、原生安装和签名确认。原生 UCI、BIRD 及 PF 规则支持显式复制导入，修改导入后的平台规则已实际改变出口，原有声明保持不变。最终记录含 45 次真实访问：33 次成功、6 次策略阻断、6 次网站拒绝并告警，以及跨站断链、恢复和禁止直达家宽证据。复制导入不接管原文件。
  证据：[最终记录](../../verification/personal-network-import-and-closure-2026-12-02.json) · [原生基线](../../verification/personal-network-native-baseline-2026-12-01.json) · [首次双侧安装记录](../../verification/personal-network-client-policies-2026-12-02.json)（后两者保留阶段范围）
- 交付 B 全量 14 阶段已在主干 `b39f3ab`（合入 `icsm-1334` 至 `icsm-1341` 全部界面改动后）通过 GNS3 隔离环境回归验收，全程零回执拒收，并完成全站桌面/移动端活体截图、独立 UX 终审（PASS）及仓库内夹具版本化（[`internal/integration/deliveryb/README.md`](../../internal/integration/deliveryb/README.md)）。
  证据：[交付 B 全量回归验收](../../verification/delivery-b-full-2026-12-07.json) · [控制台最终 UX 复核](../../verification/console-final-review-2026-12-07.json) · [历史 bd433a6 验收](../../verification/delivery-b-full-2026-12-06.json)

## 验收范围与边界

验收记录只证明其所述环境与范围。以下是各项验收不证明的内容：

- 集群部署与滚动演练仅覆盖同一隔离宿主，尚未覆盖多宿主故障域、跨集群备份恢复，或在该环境向 OpenWrt、OPNsense 下发新 Work。
- 20 节点 1000 角色稳态测量不覆盖物理网卡、其他平台或生产控制面持续同步负载。
- 三平台联合验收不推断物理设备吞吐、其他协议或完整前端界面。
- 个人网络 GNS3 验收不证明当前后端重启恢复、独立角色绑定抽屉及任意三跳自动 mesh/DNS 分流。
- 交付 B 全量验收限于隔离 GNS3 拓扑，不证明极端宿主负载余量、生产网络或物理网卡吞吐，也不证明极端宿主负载下的阶段回报余量（跟踪为 `icsm-1351`）。复杂现场撤下预览（Q1）已补充四类拒绝路径结构化日志，并在复杂现场实测未复现 9 分钟阻断（`icsm-1344` 已关闭）。
  证据：[Q1 实测记录](../../verification/q1-withdraw-preview-2026-12-07.json)
- 晴轨桌面与移动动效已完成两期定向浏览器验收，独立视觉复核未另行签字。
  证据：[动效一期](../../verification/console-motion-phase-one-2026-12-05.json) · [动效二期](../../verification/console-motion-phase-two-2026-12-05.json)
- 跨站家宽、多跳 mesh 与双栈 DNS 分流已在交付 B 全量验收及三平台专项记录中验证，不扩展至任意未验证多跳拓扑。
  证据：[交付 B 全量验收](../../verification/delivery-b-full-2026-12-06.json) · [Linux Mesh DNS](../../verification/linux-mesh-browser-dns-2026-12-03.json) · [OpenWrt 域名分流](../../verification/openwrt-ordered-dns-browser-2026-12-03.json) · [OPNsense DNS](../../verification/opnsense-dns-browser-2026-12-03.json)

### OpenWrt 与 OPNsense 平台实测

OpenWrt 已实测首次双栈阻断的真实转发、已有连接、整机重启、未确认批次回退和 netifd 接口循环。平台验收使用 UCI/ubus 和原生服务生命周期，LuCI 是可选界面。OPNsense 已实测原生网关安装、本地回退及混合拓扑的跨平台故障防护。原生声明配置、受管对象所有权及按批次回退见 [Linux/OpenWrt 规范](../../spec/modules/linux/design.yaml)、[OPNsense 规范](../../spec/modules/opnsense/design.yaml)及[平台验收要求](../../spec/modules/verification/design.yaml)。

## 已知限制

- Linux 内核清单观察缺少跨启动的配置身份，当前返回 `uncertain`/`unmanaged` 和可见性 `unknown`，不能直接用于自动绑定策略或推断出口可达性。OpenWrt、OPNsense 的可复用接口槽位也仍标记为 `uncertain`。
- 角色绑定当前只可编译 Linux 整接口聚合的 `all-block` 包；路由、其他分类与平台能力、控制台及跨代次持续安装不由该证据覆盖。
- 对象库与稳定出口只保存配置并返回 Work，不直接安装网络规则；完整策略消费及对象、出口、审计界面仍不完整。
- PF 保护窗口的整机与磁盘故障、绑定目标变化后的未知状态对账，以及跨代次恢复接管尚未完成验收。PF 受控退役的 mesh 变体首轮记录为失败：新 PF 已入册但没有前序时，原生准备入口因 `native-preparation-required` 拒绝；该路径随后由显式改绑（`icsm-1325`）解决，`icsm-1316` 已关闭，原记录保留为阶段范围。
  证据：[PF 退役 mesh 记录](../../verification/pf-scope-retirement-2026-12-05.json) · [PF 替换复验](../../verification/pf-scope-retirement-replacement-2026-12-05.json)
- Switchyard 不管理 WireGuard 授权、不创建跨站隧道，也不接管代理订阅和代理生命周期。外部修改冲突、不可识别源流量、未知版本和不可达出口均显式报告，不以隐式直连或持续覆盖掩盖。
