# 现网接管的人工 Gate 检查表

本文是 Gate icsm-1425（wrtdorm 真机性能测量）与 icsm-1426（逐步授权现网接管）的检查表骨架，同时说明 icsm-1566 现网预备包的用法。本文**不授权任何现网操作**：每一行带 `[ ] Lonnet 授权` 的步骤，必须在该行填入 Lonnet 本人的确认（时间与原话摘要）后才可执行；没有确认就停在该行之前。

- 完整的切换手册与回滚脚本见 [takeover-runbook.md](takeover-runbook.md) 与 [`deploy/takeover-prep/rollback/`](../../deploy/takeover-prep/rollback)（`swy-rollback-wrtdorm.sh`、`swy-rollback-opnsense.sh`，默认 `--dry-run`，已完成离线 mock-root 校验；**仍须在 icsm-1428 之后的复刻环境端到端演练确认**）。
- 复刻环境的结果不能替代现网证据（icsm-1431）。每步在现网取得的输出另存，注明设备、时间与构建 SHA。
- 设备事实来自 2026-12-10 只读核查（宿舍 ImmortalWrt 24.10.4、公司 OPNsense 26.1.11、LXC 110、CT 120）。执行当天先重新导出，以导出为准。

## 一、现网预备包

预备包让“接管前的现状”可以在本机离线核对，且不需要在设备上安装 Switchyard。

### 1. 只读导出

[`deploy/takeover-prep/export`](../../deploy/takeover-prep/export) 为四类设备各提供一个 POSIX sh 脚本：

| 脚本 | 设备 | 采集内容 |
| --- | --- | --- |
| `swy-export-wrtdorm.sh` | 宿舍 ImmortalWrt | `ip rule`/`ip route` 全部表、`nft list ruleset`（文本与 JSON）、`uci show`（network/firewall/dhcp/system 等）、dnsmasq 与 mosdns/DNS 门控配置、`wg show`、`birdc` 协议与路由、tun 接口与进程、`tun_controller` 状态、cron、脚本与规则文件哈希 |
| `swy-export-opnsense.sh` | 公司 OPNsense | `pfctl -sr/-sn/-st/-sT` 与各表条目摘要、`/tmp/rules.debug`、Unbound 转发配置、四个只读 `configctl` 状态、`opnsense-version`、接口与路由 |
| `swy-export-linux-exit.sh` | LXC 110 | 同 wrtdorm 的路由与 nft、BIRD、systemd 单元、sing-box 进程、`/root/scripts` 哈希与 cron |
| `swy-export-ct120.sh` | CT 120 | 路由、nft（含伪装规则）、`wg show`、systemd 单元；wg-portal 配置只记哈希 |

脚本的保证：

- 完整命令白名单写在脚本顶部，`sh 脚本 --list` 可打印；运行时每条命令都按白名单逐字校验，不在名单内的命令被拒绝并记入 `MANIFEST.txt`。没有任何写命令、服务启停、reload 或配置提交；唯一写入是把结果打成一个 `tar.gz` 放进 `$SWY_EXPORT_DIR`（默认 `/tmp`，OpenWrt 上是内存盘）。
- 不采集私钥、预共享密钥、代理订阅与凭据、口令：`wg show` 本身隐藏私钥；`sing-box` 配置、WARP/wgcf 账号、`config.xml`、wg-portal 配置只记 SHA-256 与大小；文本中含 private key、preshared、psk、password、secret、token、uuid 等字样的行在采集时就替换为 `<REDACTED>`。
- 采集前后各算一次路由、规则与防火墙的摘要，写入 `MANIFEST.txt`（`state-unchanged=yes` 表示脚本没有改变被观察的状态）。
- OPNsense 脚本调用的四个 `configctl` 动作（`unbound status`、`filter list tables`、`interface gateways status`、`system status`）是只读状态动作，但**尚未在真机验证**；不放心时设 `SWY_EXPORT_NO_CONFIGCTL=1` 整体跳过。

用法（设备上）：`SWY_EXPORT_DIR=/tmp sh swy-export-<角色>.sh`，取回输出的 `tar.gz` 后在设备上删除。脚本由 `assemble.sh` 从 `<角色>.in` 与公共前导 `lib.sh` 生成，修改后运行 `deploy/takeover-prep/export/assemble.sh`；`make export-scripts-check` 校验成品与源一致。

### 2. 本机脱敏

```
swy-bundle redact -in raw.tar.gz -out redacted.tar.gz -map-out /安全目录/map.json [-map-in 上次的 map.json] [-term 域名或主机名]...
```

- 公网主机地址换成 `198.18.0.0/15` 内的稳定占位；带前缀长度且主机位为零的网络前缀（如 chnroutes）保留，以便路由表仍可比对。私网、CGNAT、文档地址与链路本地地址保留。公网 IPv6 换成 `2001:db8:ffff::N`。
- MAC、WireGuard 公钥换成稳定占位；含密钥类字样的值换成加盐哈希占位，映射表**不记录秘密**；URL 里的 `user:pass@` 与 `token=` 类查询参数去掉；`-term` 指定的域名或主机名（运行时给，仓库里不写真实名称）换成占位。
- 映射表（原值到占位）只留本机：命令拒绝把它写进任何 git 工作树，文件权限 0600。`-map-in` 可让多次导出共用同一套占位。
- 点分四段的数字一律按地址处理，版本号恰好是四段时也会被换掉；脱敏包只用于核对，不是原始证据。

### 3. 离线影子比对

```
swy-bundle shadow -bundle 导出包.tar.gz -config shadow.json
```

`shadow.json` 与 `switchyard node-egress-shadow` 的私有配置同形（去掉 `namespace`），候选出口来自已发布版本。工具用导出包里的 `ip/rule4.txt`、`ip/route4-all.txt`、`nft/ruleset.json` 重放内核选路：先按入口设备在 nft 规则里取 mark，再按 `ip rule` 优先级与各表最长前缀求出口。读不出的一律记 `unknown`，不当作一致：mark 由表达式给出、规则含未建模的选择器（如 `uidrange`）、多路径跨设备、命中 blackhole/unreachable、出口名不在已发布出口内。

OPNsense 导出包用 `pf/rules.txt`（`pfctl -sr`）、`pf/tables/*.txt`、`net/netstat-route4.txt`、`net/ifconfig.txt` 重放 PF：只求值入方向规则（`pass in … keep state` 建状态后出方向不再选路），`quick` 命中即止，否则最后命中者生效；命中带 `route-to (接口 网关)` 的规则取该出口，否则查路由表最长前缀。规则带未建模条件（协议、端口、`tagged`、`probability` 等探测类别不携带的条件）、anchor、`match` 的 route-to、多网关池、无 `keep state` 的 pass、被截断的表（导出只存每表前 50 条）、blackhole/reject 路由、等长路由跨接口时，只要可能命中且各种可能结果的出口不同，就记 `unknown`。在线版：FreeBSD 上 `switchyard node-egress-shadow --config FILE` 读 `pfctl -sr`、`pfctl -t 表 -T show`、`netstat -rn -f inet`、`ifconfig -a`（命令白名单在 `internal/egressshadow/pf/live.go`，其他命令一律拒绝），表读全，所以不受导出截断影响；配置文件同 Linux，`table`、`namespace` 字段不用（`namespace` 会被拒绝）。未建模：rdr/nat 改写目的地址、桥成员口的 pfil、出方向规则。


它与在线 `node-egress-shadow` 使用同一个 `egressshadow.Compare`，报告格式相同；但重放只依据导出时刻的快照，不等于现网此刻的行为。

### 4. 发布候选

`make release-candidate`（或 `deploy/takeover-prep/release-candidate.sh`）在 `dist/` 生成 deb、ipk、linux/amd64 与 freebsd/amd64 二进制及 tar 包、`swy-bundle`、导出脚本包、PG18 tarball，并写出 `SHA256SUMS`、`BUILD-INFO.txt`（构建 SHA、工作区是否干净、工具版本）与 `manifest.json`。PG18 需要 docker 与访问 Alpine 官方仓库，`SKIP_PG18=1` 可跳过。`dist/` 不入库；下发到设备前核对 `SHA256SUMS`，并以 `BUILD-INFO.txt` 的构建 SHA 为准写入每步记录。

## 二、Gate icsm-1425：wrtdorm 真机性能测量

**决定（2026-12-17）：Lonnet 决定不做 wrtdorm 真机测量。icsm-1429 以标定后的 QEMU 近似为准，Gate icsm-1425 不执行。** 下文“前置条件”到“需要 Lonnet 确认的点”是原真机方案，仅留作记录，不再执行，其中的授权行不需要填写。

### 近似测量：输入、脚本与结果摘要

- 输入由真实编译器生成：`sh deploy/takeover-prep/bench/gen-inputs.sh OUT_DIR`，在 `OUT_DIR/a`、`OUT_DIR/b` 各写出 `RULES.nft`（`compiler.RenderOpenWrtPolicy` 的输出加钩子链与域名集合元素）、`ROUTES.batch` 与 `INPUTS.json`（条目数与摘要）。前缀是合成数据，长度分布与条目数来自 `profile-wrtdorm.json`（只含统计量）。生成物不入库。
- 规模：(a) 现网同量级，地址前缀 3998（chnroutes 3849、steam 51、stun 82、ak 12、apple 4），主表路由 4053，域名解析集合 3 组共 1832 个元素，rules 351 行；(b) 上限档，单来源 chnroutes 16384，地址前缀合计 16533，域名集合每组满容量 16384（共 49152），路由 16533。mosdns 规则按文件大小估计约 79 千条域名，留在用户态，不进转发路径。
- 脚本：`deploy/takeover-prep/bench/swy-bench.sh`（POSIX sh，默认只打印命令，加 `--run` 才执行；`--cleanup --run` 清理残留）。只用 `/tmp/swy-bench` 与三个临时命名空间，前后各取一次宿主状态摘要比对。用法示例：`sh swy-bench.sh --rules RULES.nft --routes ROUTES.batch --iperf3 /tmp/iperf/iperf3 --run --out DIR`，输出 `DIR/result.json` 与原始 iperf3、`/proc/stat` 采样。没有 iperf3 且 `nc` 不能监听时脚本拒绝运行。
- 偏离原方案之处：veth 两端 MTU 设为 1380 并关闭 GSO（编译出的规则只放行不超过 1380 字节的包）；UDP 载荷 1300 字节，不是 1400；域名规则是第二个租约、第二个受管源地址，每轮两个源地址各跑一半流。
- 结果（QEMU 来宾机，2 vCPU，CPU 限额标定到真机速度，详见 [`verification/wrtdorm-bench-approx-2026-12-17.json`](../../verification/wrtdorm-bench-approx-2026-12-17.json)）：两项标定基准对真机的相对速度不一致（ash 循环慢 3.2 倍，md5 只差约 1.4 倍），没有一个限额能同时对上，所以结果是区间：按 md5 标定为上界，按循环标定为下界。

  | 规模 | 校准 | TCP A→B（Mbit/s） | UDP 接收 A→B（Mbit/s） |
  | --- | --- | --- | --- |
  | (a) | md5 标定（上界） | 3726 → 615 | 1009 → 417 |
  | (a) | 循环标定（下界） | 1111 → 179 | 298 → 128 |
  | (b) | md5 标定（上界） | 4021 → 637 | 910 → 423 |
  | (b) | 循环标定（下界） | 1085 → 178 | 283 → 129 |

  规则集合使 TCP 吞吐降到约 16%、UDP 接收速率降到 41–46%，两个规模与两种标定结果一致；上限档并不比现网量级慢，代价主要来自小列表逐段规则与遍历的链数，不是大集合的大小。范围限制：veth 路径、虚拟化开销、不含物理口与驱动，A 的速率只是 veth 速率；真机是否达到端口速率无法由此判断。

以下为原真机方案（已取消）：目的：报告全量地址集合与域名规则在 wrtdorm 同型硬件上的吞吐、CPU 占用及与无 Switchyard 基线的差值（icsm-1399）。

### 前置条件

- [ ] 复刻环境已通过 icsm-1412、icsm-1414（规则容量放宽、大型前缀列表编译为 nft interval set）。
- [ ] icsm-1429 提供待测输入，并写明规模：全量 chnroutes 前缀路由文件、编译出的 nft 规则文件（含 interval set 与域名解析集合）、两者的条目数。本文不预设文件名，下文以 `RULES.nft`、`ROUTES.batch` 指代。
- [ ] 发布候选已构建，`SHA256SUMS` 核对通过，构建 SHA 已记录。
- [ ] 测量前先对 wrtdorm 做一次只读导出，作为“测前基线”（含 `state-unchanged=yes`）。
- [ ] 设备上有 `ip-full`（`ip netns` 与 `ip -batch` 需要）；在测前导出的 `sys/opkg-installed.txt` 里确认，没有就停止，不为测量安装系统包。

### 时间窗口

建议本地时间凌晨 01:00 至 03:30 之间的 60 至 90 分钟，工作日夜间，宿舍无人使用。已知该设备的计划任务：`warp-rotate.sh` 约 04:01、`update_chnroutes.py` 05:23，测量须在 03:45 前结束；`tun_controller` 每 10 秒探测一次，属于常驻背景，测量期间不停止它。实际时间由 Lonnet 指定。

### 测量方式

只在设备上的临时网络命名空间内加载规则并产生流量，不修改任何生产接口、`ip rule`、nft 表、UCI 与服务：

1. 安装位置只用 `/tmp/swy-bench`（内存盘，重启即清，不写 flash），不运行 `opkg install` 到根文件系统。需要的流量工具以静态二进制放在该目录；若用 iperf3，须由 Lonnet 确认其来源与方式（见确认点），备选是 busybox 的 `dd` 加 `nc`，精度较低。
2. 建三个命名空间 `swy-cli`、`swy-rt`、`swy-srv`，用 veth 串成 `cli — rt — srv`；转发开关只在 `swy-rt` 内打开（`ip netns exec swy-rt sysctl -w net.ipv4.ip_forward=1`，网络命名空间内的该项独立于宿主）。
3. 场景 A（基线，无 Switchyard 规则）：`swy-rt` 内只有两侧直连路由与空的 nft 表。
4. 场景 B（全量规则）：在 `swy-rt` 内 `ip netns exec swy-rt ip -batch ROUTES.batch` 与 `ip netns exec swy-rt nft -f RULES.nft`，使规则与路由条目数同现网量级；规则生效的是 `swy-rt` 内的转发路径。
5. 每个场景各跑三轮，每轮 60 秒，轮间隔 15 秒：
   - TCP：`iperf3 -c <srv> -t 60 -P 4`，另一端 `iperf3 -s`；
   - UDP：`iperf3 -c <srv> -u -b 0 -l 1400 -t 60`，记录接收端速率与丢包。
6. CPU 采样与流量并行，每秒读一次 `/proc/stat`（`cpu` 行的 user、nice、system、idle、iowait、irq、softirq），取 60 秒的差分，报告总占用与 softirq 占比；同时记录 `MemAvailable`（`/proc/meminfo`）与 `nf_conntrack_count`。
7. 测前与测后各取 60 秒“空载”采样（不跑流量），用来扣除生产流量与 `tun_controller` 的背景占用；B 与 A 的差值按同一窗口的背景计算。
8. 限制要如实写进报告：命名空间内的 veth 路径不经过物理网卡与驱动中断，测得的是规则与路由查找的 CPU 与转发软中断成本，不是物理口线速；要测物理口线速需要另一台流量对端接入 wrtdorm 的实际网口，那是另一个、需单独授权的方案。测量与生产流量共享 CPU，所以须在窗口内并扣背景。

### 终止条件（任一出现立即停止并进入清理）

- 测量期间宿主整体空闲 CPU 持续 10 秒低于 40%，或 `MemAvailable` 低于测前的 50%。
- 从路由器到其生产默认网关或固定探测目标的 RTT 超过测前基线 2 倍，或丢包超过 1%。
- `tun_controller` 的运行态文件（`/tmp/tun-controller-state.json`）显示当前出口发生非预期变化。
- `nf_conntrack_count` 超过 `nf_conntrack_max` 的 80%。
- 总时长超过 90 分钟，或 Lonnet 要求停止。

### 清理与回退

此测量不改动生产状态，因此“回退”就是清理，且必须核实：

1. 停止流量工具与采样进程（`kill` 本方案启动的进程，不使用 `killall`）。
2. `ip netns del swy-cli; ip netns del swy-rt; ip netns del swy-srv`（veth 随之消失）；`rm -rf /tmp/swy-bench`。
3. 重新运行导出脚本，确认 `state-unchanged=yes`，且与测前导出的 `ip/rule4.txt`、`ip/route4-all.txt`、`nft/ruleset.txt`、`uci/*.txt` 逐文件一致；不一致就停止，报告差异，不自行“修复”。
4. 核对 `tun-failover`、`sing-box`、`mosdns`、`bird`、`dnsmasq` 进程的 PID 与测前相同。

### 需要 Lonnet 确认的点

- [ ] Lonnet 授权：执行日期与窗口（填写）。
- [ ] Lonnet 授权：iperf3 来源与放置方式（自带静态二进制、或临时 `opkg -o /tmp/swy-bench` 离线根安装，或改用 `dd`+`nc`）。
- [ ] Lonnet 授权：是否接受“命名空间内测量，不含物理口线速”这一范围；要物理口线速则另开方案。
- [ ] Lonnet 授权：窗口内是否接受测量与生产流量共享 CPU。
- [ ] Lonnet 授权：终止条件的阈值（40% 空闲、2 倍 RTT、1% 丢包、80% conntrack）是否沿用。
- [ ] Lonnet 授权：现场值守人与可立即联系的方式。

## 三、Gate icsm-1426：分步接管

每一步在前一步的观察期满且成功判据成立后，才请求下一步授权。每步都要先取得 Lonnet 的授权行，再执行；任何一步失败或判据不成立，执行该步的回退，不进入下一步。完整步骤、回读校验与回滚命令见 [takeover-runbook.md](takeover-runbook.md) 与 [`deploy/takeover-prep/rollback/`](../../deploy/takeover-prep/rollback)（`swy-rollback-wrtdorm.sh`、`swy-rollback-opnsense.sh`，默认 `--dry-run`，复刻端到端演练待第二波执行）。

### 步骤 0：只读基线与回退锚点

- 前置：发布候选与 `SHA256SUMS` 就绪；icsm-1428（故障演练）、icsm-1429（性能）、icsm-1430（切换手册与一键回退）均已完成。
- 执行：对四类设备运行导出脚本，取回、脱敏、归档；确认每个导出 `state-unchanged=yes`；各设备按既有惯例做配置备份（宿舍 `/root/backup-…`、OPNsense `/conf/backup/` 的新备份、PVE 上 LXC/CT 的配置），记录备份路径与哈希。
- 成功判据：四份导出齐全；`ip/rule4.txt` 中 wrtdorm 的 94–97 号规则、`tun_controller` 运行态、`birdc show protocols` 里 `default_route` 与 `ebgp_ailelix` 状态与 2026-12-10 记录一致或差异已被解释。
- 观察时长：无需观察，一次性。
- 回退：无（只读）。
- [ ] Lonnet 授权：开始步骤 0，并确认备份位置。

### 步骤 1：部署两站对等控制面并确认站间复制

- 前置：步骤 0 完成；两站运行位置、站点标识 `siteId`、站间通路由 Lonnet 指定（样例见 [`deploy/two-site`](../../deploy/two-site)，地址为占位）；站间链路使用现有链路，不新建隧道；宿舍 PostgreSQL 18 使用 `deploy/openwrt/postgres18` 的包（`install.sh` 校验 `tarball.sha256`）。
- 执行：按[部署与运维](deployment.md)与[两站账户复制](postgres-replication.md)先后部署两站 etcd、PostgreSQL 18、Kratos 与 `switchyard serve`；`switchyard site-trust --config FILE put --site <对端> --authority <对端 authorityId>` 两站各写一条；节点此步**只接入清单与影子，不下发路由**。
- 成功判据：两站各自 `serve` 正常；一站写入的意图在对端出现；对端停机后本站继续可写、恢复后全量对账；账户复制监控无冲突事件（`switchyard_events_total{component="account-replication",event="conflict"}` 为 0）；没有对现网转发状态的任何改动（再导出一次，`ip/rule4.txt`、`ip/route4-all.txt`、`nft/ruleset.txt`、`uci/*.txt` 与步骤 0 逐文件一致）。
- 观察时长：不少于 24 小时，含一次人为断开站间链路并恢复的观察（须 Lonnet 另行确认断链操作）。
- 回退：停止两站 `serve` 及其依赖进程；设备上无转发状态变化，回退不触及转发。一键回退：由 icsm-1430 提供。手工等价：停服务与卸载包，核对导出与步骤 0 一致。
- [ ] Lonnet 授权：开始步骤 1（含两站位置与站间通路）。
- [ ] Lonnet 授权：24 小时观察期内的人为断链测试。

### 步骤 2：影子运行比对

- 前置：步骤 1 观察期满；节点已接入两站控制面；候选版本已发布；在每个要比对的设备上，`node-egress-shadow` 的配置文件（设备、源、目的、候选出口）由 Lonnet 确认。
- 执行：在 wrtdorm、LXC 110 上运行 `switchyard node-egress-shadow --config FILE`（只读，进程写闸门为影子模式）；OPNsense 上同一命令在 FreeBSD 构建里读 PF 与路由表比对（只读，不改 PF），由 Lonnet 决定何时在现场运行；同时取一次导出，用 `swy-bundle shadow` 离线再比一遍作交叉核对。
- 成功判据：每个设备与目的类别要么“一致”，要么差异已被逐条解释并由 Lonnet 认可；`unknown` 差异数为 0 或逐条说明；运行前后再导出，转发状态与步骤 0 一致。
- 观察时长：覆盖一个完整的 `tun_controller` 出口切换周期的样本，且不少于 24 小时，期间至少三次采样（含高峰）。
- 回退：影子运行不写原生状态，回退即停止比对进程。一键回退：由 icsm-1430 提供。
- [ ] Lonnet 授权：开始步骤 2 与影子配置文件内容。
- [ ] Lonnet 认可：差异清单（逐条）。

### 步骤 3：1 至 2 台设备试点

- 前置：步骤 2 差异已清零或被认可；Lonnet 点名试点设备（1 至 2 台）与其接入角色；回退窗口内有人值守。
- 执行：只对试点设备的角色下发路由（授权与回执链路见[混合路由](mixed-routing.md)与[Linux 节点](platform-linux.md)的 `node-routed-*` 流程）；其余设备与默认出口仍由 `tun_controller` 管理，不改。
- 成功判据：试点设备的出口与影子比对的预期一致；其余设备的出口选择不变（导出对比除试点角色外无差异）；试点设备连通性（DNS 解析、国内与海外各至少一个固定目标）正常；节点回执为已确认。
- 观察时长：不少于 48 小时，含一个宿舍用网高峰。
- 回退：撤销试点角色的路由安装，使试点设备回到 `tun_controller` 的路径。一键回退：由 icsm-1430 提供。回退判据：试点设备出现不可达、DNS 异常，或其余设备的出口发生未预期变化。
- [ ] Lonnet 授权：试点设备名单与开始时间。
- [ ] Lonnet 认可：48 小时观察结论。

### 步骤 4：接管默认出口并停用 tun_controller

- 前置：步骤 3 观察期满；Lonnet 确认接管后默认出口选择由 Switchyard 的出口健康探测与切换（`node-egress-switch-watch`）负责；确认 `tun_controller` 的 `/etc/tun-controller.json` 与 `/etc/tun-failover/ceiling` 已存档（导出里已有哈希，另存一份内容的备份由 Lonnet 现场做）。
- 执行：节点接管默认出口并在 BIRD 侧与既有 `default_route` 写入者不并发；随后停用 `tun_controller`：procd 服务名为 `tun-failover`，仅停用与取消开机启用，**不删除脚本与配置**。停用前确认当时没有进行中的 `birdc configure` 事务。
- 成功判据：默认出口由 Switchyard 选择且与 `ip route show table main` 的默认路由一致；人为使一条出口不可达（须 Lonnet 单独确认的演练）时，切换时间与复刻演练同量级；`birdc show protocols` 中 `default_route` 无异常；`ebgp_ailelix` 仍为 `Established`。
- 观察时长：不少于 72 小时，含一次出口抖动或计划内手动上限变更的实际观察。
- 回退：重新启用并启动 `tun-failover`，停止 Switchyard 对默认出口的选择，确认 `/tmp/tun-controller-state.json` 恢复更新、默认路由回到 `tun_controller` 管理的出口。一键回退：由 icsm-1430 提供。手工等价（待 icsm-1430 演练定稿）：`/etc/init.d/tun-failover enable && /etc/init.d/tun-failover start`，随后 `birdc show protocols` 与导出核对。回退判据：默认出口失去选择、切换时间明显劣于演练、`default_route` 报警。
- [ ] Lonnet 授权：接管默认出口。
- [ ] Lonnet 授权：停用 `tun_controller`（与上一行分开确认）。
- [ ] Lonnet 授权：出口不可达演练。

### 步骤 5：逐个下线旧脚本与面板

按顺序逐个下线，每项一次授权、一段观察期，通过后才做下一项。每项都只停用与取消开机启用，保留文件到最终收尾授权。

| 序 | 对象 | 停用方式（手工等价，待 icsm-1430 定稿） | 成功判据 | 观察 | 回退 |
| --- | --- | --- | --- | --- | --- |
| 5.1 | `update_chnroutes.py`（cron 05:23） | 注释 `/etc/crontabs/root` 对应行并 重启 cron 服务（`/etc/init.d/cron restart`）；记录原行 | chnroutes 前缀集合由 Switchyard 的规则源更新接管，前缀数量与更新时间正常；`birdc configure` 的写入者只剩一个 | 不少于 7 天，含至少一次规则源刷新 | 恢复该 cron 行（由 icsm-1430 提供） |
| 5.2 | `claude_dns_gate.py`（`127.0.0.1#5335`） | 先把 dnsmasq 上游改回，再停服务；这一步改 DNS 链，须逐项确认 | 受保护域名的“路由就绪后才返回应答”语义仍成立（泄漏监测无命中）；DNS 查询成功率不降 | 不少于 7 天 | 重启服务并恢复 dnsmasq 上游（由 icsm-1430 提供） |
| 5.3 | 白名单同步 `claude_company_sync.py` | 停用其调用方；公司 OPNsense 侧别名保持原样不动 | 公司侧白名单别名与新来源一致 | 不少于 7 天 | 恢复调用方（由 icsm-1430 提供） |
| 5.4 | 9092 面板（uhttpd `tun-panel`） | 停止并取消 `tun-panel` 服务；`/www/tun-panel` 保留 | 已无人依赖面板入口；控制台可替代其查看与手动上限功能 | 不少于 7 天 | 重新启用服务（由 icsm-1430 提供） |

- [ ] Lonnet 授权：5.1 下线 `update_chnroutes.py`。
- [ ] Lonnet 授权：5.2 下线 `claude_dns_gate.py`（含 dnsmasq 上游改动）。
- [ ] Lonnet 授权：5.3 下线白名单同步。
- [ ] Lonnet 授权：5.4 下线 9092 面板。
- [ ] Lonnet 授权：最终收尾（删除已停用脚本、配置与 cron 备份行；此前所有回退点保持可用）。

### 公司侧

OPNsense（`vm105` 下游透明三层受管模式，以及双站场景下经 PF `route-to` 对接 `LXC 110` 的拓扑）的切换、回读校验与回滚见 [takeover-runbook.md](takeover-runbook.md)；其中 Unbound 备用上游与 tun4 家宽选择器的拆分属于网络侧改动，需 Lonnet 单独确认，本文不预设。

## 四、需要 Lonnet 先回答的问题

2026-12-20 已确认的个人网络部署口径（本文仍不授权任何现网操作；产品本身保留完整两站对等部署与演练能力）：

1. 个人网络控制面部署：**`wrtdorm` 单站全控一体机**（控制面、两套 etcd、PostgreSQL 18、Kratos 与节点 agent 同机），下游 `opnsense`（`vm105`，关闭 WireGuard 与 Outbound NAT，WAN `192.168.1.10/24`）纳入 Switchyard 受管节点，`LXC 110` 与 `CT 120` 停机退役。Switchyard 项目本身不退化为单站。
2. 性能测量：已于 2026-12-17 确认不做真机测量，以标定后的 QEMU 近似测量为准（Gate icsm-1425 不执行）。
3. 仍待接管前确认：步骤 3 的试点设备名单（1 至 2 台）、以及各步观察时长（24/48/72 小时、7 天）是否合适。
