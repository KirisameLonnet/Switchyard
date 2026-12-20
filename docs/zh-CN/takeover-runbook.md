# 现网切换与回滚手册

[文档索引](README.md) | [Gate 检查表](takeover-gates.md) | [部署与运维](deployment.md)

本文面向运维执行，给出 Switchyard 现网接管的分步切换、回读校验、回滚脚本用法与退出条件。本文**不授权修改生产网络**：带授权要求的步骤必须在 [takeover-gates.md](takeover-gates.md) 填入 Lonnet 确认后执行。

> 拓扑口径（2026-12-20）：Switchyard **保留完整两站对等复制与演练能力**（见[第六节：双站对等部署与切换](#六双站对等部署与切换)），不得退化为单站。Lonnet 个人网络实际部署目标为 **`wrtdorm` 单站全控一体机 + 下游透明三层受管 `opnsense`（`vm105`）**；原公司侧 `LXC 110` 与 `CT 120` 已停机退役。

## 一、脚本与路径

| 用途 | 路径 | 默认行为 |
| --- | --- | --- |
| `wrtdorm` 分步回滚 | [`deploy/takeover-prep/rollback/swy-rollback-wrtdorm.sh`](../../deploy/takeover-prep/rollback/swy-rollback-wrtdorm.sh) | `--dry-run`（传入 `--apply` 才执行） |
| `opnsense` 分步回滚 | [`deploy/takeover-prep/rollback/swy-rollback-opnsense.sh`](../../deploy/takeover-prep/rollback/swy-rollback-opnsense.sh) | `--dry-run`（传入 `--apply` 才执行） |
| 离线 mock-root 测试 | [`deploy/takeover-prep/rollback/test-rollback.sh`](../../deploy/takeover-prep/rollback/test-rollback.sh) | 隔离临时目录，不触碰宿主 |
| 故障与重启演练脚本 | [`internal/integration/takeoverlab/fault-reboot-drill.sh`](../../internal/integration/takeoverlab/fault-reboot-drill.sh) | `--dry-run`（第二波传入 `--run`） |
| 单站 OpenWrt 模板 | [`deploy/openwrt/examples/`](../../deploy/openwrt/examples) | `serve-single-site.json`、`egress-switch-openwrt.json` 等 |
| 两站对等配置样例 | [`deploy/two-site/`](../../deploy/two-site) | `serve-site-a.json`、`serve-site-b.json`、`node-egress-switch.json` |

回滚脚本通用参数：`--step 1|2|3|4|5.1|5.2|5.3|5.4|all`、`--dry-run`（默认）、`--apply`、`--backup-dir DIR`（默认 `/var/backups/switchyard-rollback`）、`--root DIR`（或环境变量 `SWY_ROLLBACK_ROOT`）。回滚前自动将当前文件另存至 `<backup-dir>/pre-rollback-<UTC时间>/`，不删除 `/srv/switchyard/`、`/etc/switchyard/`、`/www/tun-panel/` 与 `/conf/config.xml` 数据目录。

## 二、前置条件与步骤 0（只读基线与回退锚点）

1. 发布候选构建完成，`SHA256SUMS` 核对通过，记录 `BUILD-INFO.txt` 的构建 SHA。
2. 确认故障/重启演练（`icsm-1428`）与近似性能测量（`icsm-1429`）结论已归档；`icsm-1425` 真机测量按 2026-12-17 决定不执行。
3. 在 `wrtdorm` 与 `opnsense` 执行只读导出并确认 `MANIFEST.txt` 中 `state-unchanged=yes`。SSH 连接统一使用管理 IP 参数而非依赖易失效的主机名解析（默认示例 `WRTDORM_ADDR=192.168.1.1`、`OPNSENSE_ADDR=192.168.10.1`，执行时可按现场实际管理路径覆盖）：
   ```sh
   WRTDORM_ADDR=${WRTDORM_ADDR:-192.168.1.1}
   OPNSENSE_ADDR=${OPNSENSE_ADDR:-192.168.10.1}
   # wrtdorm（只读导出，执行后立即删除远端 /tmp 压缩包）
   ssh -o BatchMode=yes -o ConnectTimeout=5 "root@${WRTDORM_ADDR}" 'SWY_EXPORT_DIR=/tmp sh -s' \
     < deploy/takeover-prep/export/swy-export-wrtdorm.sh
   # opnsense（不放心 configctl 时加 SWY_EXPORT_NO_CONFIGCTL=1）
   ssh -o BatchMode=yes -o ConnectTimeout=5 "root@${OPNSENSE_ADDR}" 'SWY_EXPORT_DIR=/tmp SWY_EXPORT_NO_CONFIGCTL=1 sh -s' \
     < deploy/takeover-prep/export/swy-export-opnsense.sh
   ```
4. 将回退锚点写入持久备份目录 `/var/backups/switchyard-rollback/`（目录结构与原绝对路径一致，供回滚脚本自动识别）：
   - `wrtdorm`：`/etc/tun-controller.json`、`/etc/tun-failover/ceiling`、`/etc/crontabs/root`、`/etc/dnsmasq.conf`、`/etc/config/dhcp`、`/etc/config/uhttpd`、`/etc/config/switchyard-node`。
   - `opnsense`：`/conf/config.xml`、`/usr/local/etc/pf.conf`、`/usr/local/etc/unbound.opnsense.d/*.conf`、`pfctl -t <表> -T show` 导出到 `pf/tables/<表>.txt`。
5. 取回导出包（核对远端与本地 SHA-256 一致）、本机运行 `swy-bundle redact` 脱敏归档，并立即删除设备 `/tmp` 下的临时压缩包（确认无残留）。
6. 启用 OpenWrt DNS 白名单类前，无需强制预装 `kmod-dummy`：`ApplyDNSClassSink` 在内核缺少 `dummy` 模块时自动回退为无成员空 `bridge` 接口 `swysink`（`stp_state 0`）。已核实 `wrtdorm` 当前未安装 `kmod-dummy` 且 `br-lan` 上无重复 `proto bird` 直连路由（若其他接口存在 `proto bird` 与 `proto kernel` 重复前缀，须在启用前确认不会触发 `stableReturnRoute` 唯一性拒绝）。

## 三、个人网络单站全控切换步骤（`wrtdorm` + 下游 `opnsense`）

架构要点：
- `wrtdorm` 同机运行控制面（`serve`）、意图 `etcd`、恢复权威 `etcd`、PostgreSQL 18、Kratos 与节点 agent，使用 [`deploy/openwrt/examples/serve-single-site.json`](../../deploy/openwrt/examples/serve-single-site.json) 与 [`egress-switch-openwrt.json`](../../deploy/openwrt/examples/egress-switch-openwrt.json)。
- 下游 `opnsense`（`vm105`）已关闭 WireGuard 与 Outbound NAT，WAN 为 `192.168.1.10/24`，下游 LAN 为 `192.168.10.0/24`；须通过独立管理网卡/VLAN 接入 `wrtdorm`（遵循 `icsm-101`，管理网卡不得与入口或候选出口共用）。
- `wrtdorm` 策略编译必须将 `192.168.10.0/24` 纳入 `InternalDestinations`，并在 `OpenWrtReplyPrefixes` 配置经下一跳 `192.168.1.10` 的回程。

### 步骤 1：部署 `wrtdorm` 单站控制面并接入下游 `opnsense` 清单

执行：
1. 在 `wrtdorm` 按[部署与运维](deployment.md#单站一体机模板openwrt)安装 `switchyard`、`etcd`、PostgreSQL 18、Kratos 与 `webRoot`，写入 `/etc/switchyard/etcd-intent.yaml`、`etcd-recovery.yaml`、`serve.json`。
2. 确认 `/etc/config/switchyard-node` 中 `dns_gate` 与 `egress_switch` 保持 `enabled '0'`（本步不下发路由）。
3. 应用数据库迁移，依次执行 `switchyard init-admin`、`provision-authority`、`authorize`，启用并启动 `/etc/init.d/switchyard`。
4. 确认防火墙仅对本机与受管 LAN/管理 VLAN 开放 `8443..8448`；在 `opnsense`（`vm105`）按独立管理路径执行只读接入（`node-opnsense-inventory` / `node-inventory-inspect`）。

回读校验：
```sh
curl -fsS http://127.0.0.1:9090/readyz
logread -e switchyard | tail -n 50
# 再跑一次只读导出，确认 ip rule / ip route / nft / uci 与步骤 0 逐文件一致
```

观察时长：不少于 24 小时。  
退出/回滚判据：控制面无法就绪、内存/存储异常，或发现任何未授权的转发状态变化。  
回滚命令：
```sh
sh swy-rollback-wrtdorm.sh --step 1            # 先 dry-run 核对
sh swy-rollback-wrtdorm.sh --step 1 --apply
sh swy-rollback-opnsense.sh --step 1 --apply   # 若已在 opnsense 启用 rc 服务
```

### 步骤 2：影子运行比对（只计算不安装）

执行：
1. `wrtdorm` 运行 `switchyard node-egress-shadow --config FILE`（含 LAN 默认、`claude` 域名类及下游 `192.168.10.0/24` 经 `192.168.1.10` 的样本）。
2. `opnsense`（FreeBSD 构建）运行 `switchyard node-egress-shadow --config FILE`（透明三层模式下按路由表默认网关求值，源网段覆盖 `192.168.10.0/24`）。
3. 使用步骤 0/当下导出包在本机执行 `swy-bundle shadow -bundle <导出包> -config shadow.json` 交叉核对。

回读校验：每个设备与目的类别均为“一致”或已逐项解释并获 Lonnet 认可；`unknown` 数为 0 或逐条说明；运行前后原生状态摘要一致（`ip rule`/`ip route`/`nft`、`pfctl -sr/-sn/-sT`/`netstat -rn -f inet`）。

观察时长：不少于 24 小时，至少覆盖一个完整 `tun_controller` 切换周期和三次采样（含高峰）。  
退出/回滚判据：影子进程异常写入原生状态，或存在未解释的关键类别差异。  
回滚命令：
```sh
sh swy-rollback-wrtdorm.sh --step 2 --apply
sh swy-rollback-opnsense.sh --step 2 --apply
```

### 步骤 3：1 至 2 台设备试点

执行：
1. 仅针对 Lonnet 点名的 1 至 2 台试点设备及其接入角色下发策略；其余设备与默认出口仍由 `tun_controller` 管理。
2. 如在 `opnsense` 下发受管 PF 规则，执行前必须跑 `node-opnsense-prepare --config FILE --management MGMT_FILE --verify-ingress-rules`，确保独立管理路径 TLS 与对端摘要通过。

回读校验：
- 试点设备国内直连、海外默认、`claude` 域名类的 DNS 与业务包同出口（抓包确认），非试点设备出口不变。
- `wrtdorm` 侧确认存在 `192.168.10.0/24` 经 `192.168.1.10` 的回程路由且双向可通。
- 控制面回执状态为已确认。

观察时长：不少于 48 小时，含用网高峰。  
退出/回滚判据：试点设备不可达、DNS 异常、白名单泄漏，或非试点设备出口变化。  
回滚命令：
```sh
sh swy-rollback-wrtdorm.sh --step 3 --apply
sh swy-rollback-opnsense.sh --step 3 --apply   # 若试点含 opnsense 受管 PF 规则
```

### 步骤 4：接管默认出口并停用 `tun_controller`

执行：
1. 确认当时无进行中的 `birdc configure` 事务。
2. 在 `/etc/config/switchyard-node` 启用 `egress_switch`，启动 `/etc/init.d/switchyard_egress_switch`。
3. 单独取得 Lonnet 授权后，仅停用与禁用 `/etc/init.d/tun-failover`（**不删除脚本与配置**）：
   ```sh
   /etc/init.d/tun-failover stop
   /etc/init.d/tun-failover disable
   ```
4. 若同时切换 `opnsense` 受管 PF 策略，按 [platform-opnsense.md](platform-opnsense.md) 启用 `switchyard_stages` 与 `switchyard_gateway`。

回读校验：
```sh
ip -4 route show table main | head -n 20
ip -4 route get 192.168.10.10
birdc show protocols
# 在 opnsense 上：
pfctl -sr && pfctl -sT && netstat -rn -f inet && configctl unbound status
```
确认 `ebgp_ailelix` 保持 `Established`；默认出口切换耗时与复刻演练同量级。

观察时长：不少于 72 小时，含一次抖动或手动上限变更观察。  
退出/回滚判据：默认出口失选、切换耗时显著劣化、`default_route` 异常、`192.168.10.0/24` 回程中断或管理路径失联。  
回滚命令（脚本自动先停 `switchyard_egress_switch` 再拉起 `tun-failover`，避免双写）：
```sh
sh swy-rollback-wrtdorm.sh --step 4 --apply
sh swy-rollback-opnsense.sh --step 4 --apply   # 不自动重开 WireGuard 或 Outbound NAT
```

### 步骤 5：逐个下线旧脚本与面板

每项独立授权、独立观察期（不少于 7 天），只停用不删除文件：

| 序 | 对象 | 切换动作 | 回读校验 | 回滚命令 |
| --- | --- | --- | --- | --- |
| 5.1 | `update_chnroutes.py` | 注释 `/etc/crontabs/root` 对应行，`/etc/init.d/cron restart` | Switchyard 规则源前缀数与刷新时间正常；`birdc configure` 仅单写入者 | `sh swy-rollback-wrtdorm.sh --step 5.1 --apply` |
| 5.2 | `claude_dns_gate.py`（`127.0.0.1#5335`） | 先停旧服务释放 `5335`，启用 `switchyard_dns_gate` 并更新 `dnsmasq` 上游后重启 `dnsmasq` | 受保护域名“路由就绪后才应答”语义成立，全部候选不可用时 DNS 与业务同失败 | `sh swy-rollback-wrtdorm.sh --step 5.2 --apply`（若动过 OPNsense Unbound 转发则再跑 `swy-rollback-opnsense.sh --step 5.2 --apply`） |
| 5.3 | `claude_company_sync.py` | 停用 `wrtdorm` 调用方（cron/init） | `opnsense` 侧别名/表状态与新来源一致 | `sh swy-rollback-wrtdorm.sh --step 5.3 --apply` 及 `sh swy-rollback-opnsense.sh --step 5.3 --apply` |
| 5.4 | 9092 面板（`tun-panel`） | 停止并禁用 `tun-panel`，保留 `/www/tun-panel` | 控制台可替代查看与手动上限操作，无外部依赖 | `sh swy-rollback-wrtdorm.sh --step 5.4 --apply` |

全量回滚（极端故障，按 `5.4 → 5.3 → 5.2 → 5.1 → 4 → 3 → 2 → 1` 逆序执行）：
```sh
sh swy-rollback-wrtdorm.sh --step all          # 先 dry-run
sh swy-rollback-wrtdorm.sh --step all --apply
sh swy-rollback-opnsense.sh --step all --apply
```

## 四、下游透明三层 `opnsense` 专项核对

1. **拓扑前提**：确认 `vm105` 上 WireGuard 与 Outbound NAT 已关闭，WAN `192.168.1.10/24`、LAN `192.168.10.0/24`，独立管理网卡/VLAN 可直达 `wrtdorm`。
2. **回程验证**：从 `wrtdorm` 检查 `ip -4 route get 192.168.10.10` 指向 `via 192.168.1.10`；从下游 `192.168.10.0/24` 客户端探测内网/直连/代理/白名单域名。
3. **回滚约束**：`swy-rollback-opnsense.sh` 不会自动开启 WireGuard 或 Outbound NAT；若需恢复旧隧道拓扑，必须由 Lonnet 另行授权并手工变更。
4. **存储约束**：FreeBSD 14.3/UFS 节点启用受管 PF 持久化前须为写穿磁盘（`writecache_mode=0`，见 [platform-opnsense.md](platform-opnsense.md)）。

## 五、统一退出条件（任一触发即停止推进并评估回滚）

- 任一白名单域名类出现 DNS 与业务包走不同出口，或全部候选不可用时经其他出口泄漏。
- `wrtdorm` 的 `ebgp_ailelix` 跌出 `Established`，或 `default_route` 出现并发写入冲突。
- `opnsense` 独立管理路径 TLS 探针失败或对端证书摘要不匹配。
- `192.168.10.0/24` 下游流量丢包或回程路由消失。
- 控制面停止期间数据面发生转发中断，或规则摘要发生非预期变化。
- Lonnet 要求中止。

## 六、双站对等部署与切换

Switchyard 产品完整保留两站对等控制面（无固定主站、无第三地仲裁）。标准双站部署按以下要点执行，配置样例见 [`deploy/two-site/`](../../deploy/two-site)，账户复制与备份详见 [postgres-replication.md](postgres-replication.md) 和 [backup.md](backup.md)：

1. **两站拓扑与角色**：
   - 站 A（例如宿舍 `wrtdorm`）与站 B（例如公司 Debian LXC）各运行一套完整控制面：本站意图 `etcd` 与恢复权威 `etcd`（各单成员）、PostgreSQL 18、Kratos 与 `serve`。
   - `etcd` 不跨站，意图经 `siteReplication`（mTLS gRPC）双向复制；账户经 PostgreSQL 18 双向逻辑复制同步并由 `accountReplication` 监控。
2. **双站切换差异点**：
   - **步骤 1**：先按顺序拉起两站 `etcd → PostgreSQL 18 → Kratos → serve`，两站各自执行：
     ```sh
     switchyard site-trust --config FILE put --site <对端 siteId> --authority <对端 authorityId>
     ```
     验证一站写入的对端可见、单站停机后存活站继续可写、账户复制冲突指标 `switchyard_events_total{component="account-replication",event="conflict"}` 为 0。观察期内须含一次经授权的人为断链与恢复收敛验证（目标 <=60s）。
   - **节点配置**：使用 [`deploy/two-site/node-egress-switch.json`](../../deploy/two-site/node-egress-switch.json)，`receipt.addresses` 本站在前、对端在后，`receipt.authorityIds` 与之严格一一对应，`authorityPublicKeys` 列出两站指令签名公钥，`receipt.authorityRegistry` 指向持久化文件。
   - **公司侧旧节点映射（仅适用于保留 `LXC 110`/`CT 120` 的双站场景）**：公司 OPNsense 经 PF `route-to` 交给 `LXC 110` 时采用对称回程（`LXC 110` 将 LAN 回包经 OPNsense 送回，不依赖 sloppy 状态）；`CT 120` 经地址伪装接入的 WG 客户端作为单个接入角色纳管，产品不做地址转换。
   - **双站回滚**：先停止两站 `serve`（避免单侧继续复制覆盖），再分别在两站节点执行回滚脚本。
3. **当前边界说明**：按 [deployment.md](deployment.md#站点信任记录与节点登记) 记录，双站多 authority 高水位切换目前覆盖 Linux 路由阶段、角色绑定和 Linux 路由许可；OPNsense、OpenWrt 计划链与 takeover 链的多 authority 支持仍待后续补齐。

## 七、验证状态说明

- **已离线核实**：`swy-rollback-wrtdorm.sh`、`swy-rollback-opnsense.sh` 与 `fault-reboot-drill.sh` 的 POSIX `sh -n` 语法校验，以及 `test-rollback.sh` 对两套回滚脚本 `--dry-run` 零改动、参数校验、`--apply` 各步骤行为、顺序与幂等性的 mock-root 验证。
- **留待第二波执行（尚未在运行中的 `takeoverlab` 验证）**：`fault-reboot-drill.sh --run` 的全部 10 个故障与重启场景（`backend-down`、`flap`、`all-down`、`recovery-debounce`、`manual-ceiling`、`two-site-single-failure`、`partition-conflict-60s`、`control-plane-stop`、`control-plane-late-start`、`wrtdorm-power-cycle`），以及本手册在复刻环境中的端到端切换与回退演练。
- **需 Lonnet 单独授权后方可执行**：一切面向生产设备 `wrtdorm`、`opnsense` 的只读导出、控制面部署与分步切换操作。
