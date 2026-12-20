# 版本兼容表与安装包

本文列出 Switchyard 安装包、支持的平台与组件版本，以及 `deb`、`ipk` 和静态二进制的安装、升级步骤。控制面架构与部署形态见 [deployment.md](deployment.md)，各平台节点操作见 [platform-linux.md](platform-linux.md)、[platform-openwrt.md](platform-openwrt.md) 和 [platform-opnsense.md](platform-opnsense.md)。

## 安装包

`make packages` 在 `dist/` 下生成以下文件，并写入 `dist/SHA256SUMS`：

| 文件 | 用途 |
| --- | --- |
| `switchyard_0.1.0_amd64.deb` | Debian 公共包：`switchyard` 二进制、LICENSE 和 `switchyard` 系统用户。 |
| `switchyard-control_0.1.0_amd64.deb` | Debian 系控制面：systemd 单元、etcd/serve 配置模板。 |
| `switchyard-node_0.1.0_amd64.deb` | Debian 系 Linux 节点：`switchyard-node`、`switchyard-node-restore` 与 `switchyard-binding` 单元。 |
| `switchyard_0.1.0_x86_64.ipk` | ImmortalWrt / OpenWrt 公共包：`switchyard` 二进制与 LICENSE。 |
| `switchyard-control_0.1.0_x86_64.ipk` | ImmortalWrt / OpenWrt 控制面：procd 脚本、UCI 与 etcd/serve 配置模板。 |
| `switchyard-node_0.1.0_x86_64.ipk` | ImmortalWrt / OpenWrt 节点：`switchyard_fw4`、`switchyard_dns_gate`、`switchyard_egress_switch` procd 服务与 `/etc/config/switchyard-node`（后两者默认禁用）。 |
| `switchyard_0.1.0_linux_amd64.tar.gz` | Linux amd64 静态二进制，含 `LICENSE`。 |
| `switchyard_0.1.0_freebsd_amd64.tar.gz` | FreeBSD amd64 静态二进制，用于 OPNsense 节点，含 `LICENSE`。 |

三个包可以同机共存：`switchyard` 只含二进制和 LICENSE，`switchyard-node` 与 `switchyard-control` 依赖它并只安装各自的单元、配置和模板。宿舍 wrtdorm 这类同时承担节点、etcd 成员和 `serve` 的主机可以一次装齐。`deb` 和 `ipk` 中的 `/etc/switchyard/*.yaml`、`*.json` 与 `/etc/config/switchyard` 标记为配置文件（Debian `conffiles`、OpenWrt 配置文件），升级时保留本地修改。含凭据的 `/etc/switchyard/*.yaml` 和 `serve*.json` 安装权限为 `0600`；Debian 上属主为 `switchyard`（与 systemd 单元的 `User=` 一致），OpenWrt 上为 `root`。`/etc/config/switchyard` 不含凭据，保持 `0644`。

## 节点平台

| 平台 | 验证版本 | 架构 | 安装方式 |
| --- | --- | --- | --- |
| OpenWrt | 25.12.6 | x86_64 | `switchyard-node` / `switchyard-control` ipk |
| ImmortalWrt | 24.10.4 | x86_64 | `switchyard-node` / `switchyard-control` ipk |
| OPNsense | 26.1.11_10（FreeBSD 14.3） | amd64 | `switchyard_0.1.0_freebsd_amd64.tar.gz` 与仓库内原生脚本 |
| Debian | 12 及以上 | amd64 | `switchyard-node` deb |

未列入上表的固件版本继续拒绝安装。升级路由器固件前先在复刻环境验证新版本，验证通过后再更新本表；流程见[固件升级与回退](#固件升级与回退)。

## 固件升级与回退

节点只接受上表中的精确发行版、版本和目标架构。升级路由器固件前按以下顺序执行；未完成复刻验证的镜像不要进入生产。

### 1. 复刻环境验证

用与生产相同的固件镜像（记录 `sha256sum`）在 GNS3 或虚拟机中复刻目标设备，接口角色、存储布局和启动方式保持一致。

OpenWrt / ImmortalWrt：

1. 启动后核对 `ubus call system board` 的 `distribution`、`version`、`target`，以及 `nft --version`、`bird --version`、`ip -V`。
2. 运行 `switchyard node-openwrt-inspect`，再完成一次阻断或路由策略的准备、安装和回读。
3. 确认 `sysupgrade -l` 的保留列表包含下文路径；执行一次 `sysupgrade` 到同一镜像，确认配置、`/srv/switchyard` 和服务自启都能恢复。

可复用的复刻脚本见 [openwrt_formal_node_guest.sh](../../internal/integration/virtual/openwrt_formal_node_guest.sh) 和 [gns3_routed_lab.cjs](../../internal/integration/virtual/gns3_routed_lab.cjs)。

OPNsense：

1. 使用同一份签名 sets 与包介质，按 [test_opnsense_offline_upgrade.sh](../../internal/integration/virtual/test_opnsense_offline_upgrade.sh) 的流程更新 base、kernel 和 `opnsense`/`os-frr` 包。
2. 核对 `opnsense-version`、`uname -r` 和 `pkg-static query` 的版本，运行 `switchyard node-opnsense-inspect` 及一次受管规则安装/回读。
3. 记录介质校验和与命令输出。

验证未通过时停止，不更新支持列表，也不升级生产设备。

### 2. 更新支持列表

支持列表编译在二进制中，没有单独的运行时数据文件。更新时必须同时修改判定入口、测试和本文表格：

| 平台 | 实际位置 | 修改方式 |
| --- | --- | --- |
| OpenWrt / ImmortalWrt 运行时 | `internal/platform/openwrt/observation_linux.go` 的 `supportedNativeRelease` | 修改接受的 `Distribution`、`Version`、`Target`；`inventory_linux.go` 复用同一函数。 |
| OpenWrt / ImmortalWrt 编译 | `internal/compiler/openwrt_block.go` 的 `validOpenWrtBuild` | 与运行时同步修改；阻断、路由和策略编译都调用该函数。 |
| OPNsense 版本 | `internal/domain/native_opnsense.go` 的 `OPNsenseScopedRuleVersion`、`internal/platform/opnsense/observe_freebsd.go` 的 `systemVersion` | 修改精确版本和 `26.1.` 前缀判定。 |
| OPNsense 内核 | `internal/platform/opnsense/inventory_freebsd.go` | 修改精确的 `FreeBSD` 内核版本。 |
| OPNsense 原生安装 | `internal/platform/opnsense/native_install_freebsd.go`、`internal/platform/opnsense/native/policy_filter.php`、`scoped_filter.php` | 修改 `opnsense-version` 精确字符串；PHP 入口也会拒绝未验证版本。 |

修改后同步更新本文“节点平台”表、测试夹具和 `internal/integration/virtual` 中的版本断言，然后运行：

```sh
go test ./internal/platform/openwrt ./internal/platform/opnsense ./internal/compiler
```

重新构建二进制和安装包，并在复刻环境重跑第 1 节。只改文档、只改运行时或只改编译入口都会造成支持范围不一致。

### 3. 生产 sysupgrade

1. 确认公司站点的控制面在线。两站各有独立的单成员 etcd，宿舍路由器升级期间本站 etcd 不可用，节点和用户改由公司站点服务，站间复制在宿舍恢复后重新对账；不要在公司和宿舍同时升级。
2. 备份配置、etcd 快照和成员清单：

   ```sh
   sysupgrade -b /tmp/switchyard-backup.tar.gz
   etcdctl --endpoints=ENDPOINTS --cacert=CA --cert=CERT --key=KEY snapshot save /srv/switchyard/backup-intent.db
   etcdctl --endpoints=RECOVERY_ENDPOINTS --cacert=CA --cert=CERT --key=KEY snapshot save /srv/switchyard/backup-recovery.db
   etcdctl --endpoints=ENDPOINTS --cacert=CA --cert=CERT --key=KEY member list -w table
   ```

3. 对照 [sysupgrade.conf](../../deploy/openwrt/etc/sysupgrade.conf) 核对保留项，至少包含：

   ```
   /etc/config/switchyard
   /etc/switchyard/
   /etc/init.d/switchyard
   /usr/sbin/switchyard
   /usr/sbin/etcd
   /srv/switchyard/
   ```

4. 执行 `sysupgrade -v IMAGE`，不要加 `-n`（该选项会丢弃配置）。
5. 启动后检查 `logread -e switchyard`、`/etc/init.d/switchyard status`、`etcdctl endpoint health` 和 `member list`，确认成员 ID、数据目录和服务状态。

### 4. etcd 数据目录陈旧时的处置

两站部署中每套 etcd 在本站只有一个成员，下面的移除重加只适用于仍有多个成员的旧集群；单成员集群数据陈旧或丢失时，改按[两站互备](backup.md#从快照恢复一站并重新加入站间复制)从快照恢复。

`sysupgrade` 会保留 `/srv/switchyard/etcd-intent` 和 `etcd-recovery`，因此升级后的成员会带着旧数据重新加入。按日志和成员清单判断：

- 正常重入：`member list` 中仍是升级前的同一成员 ID，`endpoint health` 正常，日志没有 `member ... has been removed`、`required revision has been compacted` 或 `cluster ID mismatch`。此时不需要移除成员。
- 需要移除重加：升级期间该成员被集群移除、被替换，或日志报告成员已移除、数据落后于压缩点、cluster ID 不一致。不要用旧数据强启：
  1. 保留当前数据目录副本，并尽可能对仍可用的成员做快照。
  2. 若旧成员仍在集群中，先 `etcdctl member remove MEMBER_ID`。
  3. 把 `/srv/switchyard/etcd-intent`（以及恢复权威对应目录）移到备份位置，创建空目录。
  4. 用 `etcdctl member add NAME --peer-urls=PEER_URL` 重新加入，按输出的 `ETCD_INITIAL_CLUSTER` 启动，`initial-cluster-state` 使用 `existing`。
  5. 用 `endpoint health`、`member list` 和节点重新上报确认。
- 本站 etcd 数据丢失时不要用旧数据强启：按[两站互备](backup.md#从快照恢复一站并重新加入站间复制)从快照恢复，再让站间复制对账。
- 恢复权威 etcd 与意图 etcd 分别检查、分别处置，不要只恢复其中一套。

### 5. 回退

1. 保留升级前的固件镜像、`switchyard-backup.tar.gz` 和两套 etcd 快照，记录旧镜像 `sha256`。
2. 用 `sysupgrade -F OLD_IMAGE` 回刷旧固件；需要清空新配置时加 `-n`，随后从备份恢复 `/etc/config/switchyard` 和 `/etc/switchyard/`。
3. 恢复 `/srv/switchyard` 或 etcd 快照。若升级后已经移除并重加过成员，先按第 4 节核对成员 ID；不要把旧数据目录直接覆盖到正在运行的成员上。
4. 启动后运行 `node-openwrt-inspect`、一次策略回读和 `etcdctl endpoint health`，确认节点重新上报。

### 6. OPNsense opnsense-update

1. 在复刻环境用同一签名介质执行 base/kernel 和包更新，核对 `OPNsense 26.1.11_10 (amd64)`、`14.3-RELEASE-p16`、`opnsense 26.1.11_10`、`os-frr 1.53_3`、`frr10 10.6.1`。
2. 生产升级前备份 `/conf`（含 `/conf/switchyard`）、当前包版本和 PF/FRR 状态。记录 `opnsense-version` 与 `uname -r`。
3. 使用 OPNsense 官方 `opnsense-update` 和签名仓库更新；示例命令见 [opnsense_offline_console.cjs](../../internal/integration/virtual/opnsense_offline_console.cjs)。不要关闭签名校验。
4. 更新后核对版本、PF/FRR 和 `switchyard node-opnsense-inspect`，并重新安装或确认 configd 动作与 `switchyard_gateway` 服务；升级可能覆盖 `/usr/local/opnsense` 下的原生文件。
5. 回退时恢复旧 base/kernel 与包版本，或从 `/conf` 备份恢复配置；重启后重新核对版本、受管规则和 `switchyard_gateway`。PF/FRR 版本变化时先回退包，再恢复受管规则。

## 控制面平台

| 主机 | 版本 | 组件 |
| --- | --- | --- |
| 公司 Debian LXC | Debian 12 及以上，systemd 252 及以上 | 本站两套 etcd、PostgreSQL 18、Kratos、`serve` |
| 宿舍 ImmortalWrt | 24.10.4，x86_64 | 本站两套 etcd、PostgreSQL 18（musl 获取方式见[部署手册](deployment.md#wrtdorm-上的-postgresql-18)，未在 wrtdorm 验证）、本机 Kratos、`serve` |

两站各用本站 PostgreSQL，账户经[两站账户复制](postgres-replication.md)同步。`ory.whoami` 指向宿舍本机 Kratos 的 HTTPS 监听器（`https://127.0.0.1:PORT` 或 `https://[::1]:PORT`），不经过自制代理。

## 组件版本

| 组件 | 版本 | 适用位置 | 说明 |
| --- | --- | --- | --- |
| Switchyard | 0.1.0 | 全部 | 包版本与二进制版本一致；可用 `make packages VERSION=...` 覆盖。 |
| etcd | 3.6.17 | 两站控制面 | 每站意图与恢复权威各一个单成员集群，均使用 mTLS，不跨站。 |
| PostgreSQL | 18 | 两站各一套 | 产品身份存储与 Kratos 库；两站间原生双向逻辑复制。 |
| Kratos | 26.2.0 | 公司 LXC、宿舍 | 需要原生 `code` 恢复与 `use_continue_with_transitions`。 |
| nftables | 1.1.1（ImmortalWrt 24.10.4）、1.1.6（OpenWrt 25.12.6） | 路由器节点 | 节点原生规则安装与回读。 |
| BIRD | 2.17.1 | ImmortalWrt 24.10.4 | Linux 路由节点的默认下一跳与只读诊断。 |
| FRR | 10.6.1 | OPNsense 26.1.11 | OPNsense 网关与 PF 集成。 |
| iproute2 | 6.11 | ImmortalWrt 24.10.4 | RPDB 与路由表操作。 |
| systemd | 252 及以上 | Debian 12 及以上 | 控制面与 Linux 节点服务管理。 |
| procd | ImmortalWrt 24.10.4 / OpenWrt 25.12.6 | 路由器 | 服务自启与重启。 |
| Go | 1.26 | 构建 | `go.mod` 的最低版本。 |
| nFPM | 2.49.1 | 构建 | 固定版本，通过 `go run ...@v2.49.1` 调用。 |
| Alertmanager | 0.28.x | 监控主机 | 使用发行版或官方包，不打入 `switchyard-control`；仓库提供配置与 systemd 单元模板。 |

告警路由模板在 [deploy/alertmanager/alertmanager.yml](../../deploy/alertmanager/alertmanager.yml)，systemd 单元在 [deploy/systemd/switchyard-alertmanager.service](../../deploy/systemd/switchyard-alertmanager.service)。凭据只通过 `url_file`、`bot_token_file`、`auth_password_file` 引用 `/etc/alertmanager/secrets/` 下的文件，仓库不放真实值。

## Debian 系安装

节点包：

```sh
sudo dpkg -i switchyard_0.1.0_amd64.deb switchyard-node_0.1.0_amd64.deb
sudo systemctl daemon-reload
# 按 platform-linux.md 生成 /etc/switchyard/node.json 与 /etc/switchyard/node.seed
sudo systemctl enable --now switchyard-node.service switchyard-node-restore.service switchyard-binding.service
```

控制面包：

```sh
sudo dpkg -i switchyard_0.1.0_amd64.deb switchyard-control_0.1.0_amd64.deb
sudo systemctl daemon-reload
# 编辑 /etc/switchyard/etcd-intent.yaml、etcd-recovery.yaml、serve*.json 和证书
sudo systemctl enable --now switchyard-etcd-intent.service \
  switchyard-etcd-recovery.service switchyard-serve.service
```

`switchyard-node` 与 `switchyard-control` 可同时安装，先后顺序不限；两者都依赖 `switchyard` 公共包。控制面拆分运行时改用 `switchyard-serve-api.service`、`switchyard-serve-compiler.service` 和 `switchyard-serve-coordinator.service`，并分别生成 `serve-api.json`、`serve-compiler.json`、`serve-coordinator.json`。一体单元与 API、协调单元互斥，编译单元可并存。

升级：

```sh
sudo dpkg -i switchyard_0.1.0_amd64.deb switchyard-node_0.1.0_amd64.deb switchyard-control_0.1.0_amd64.deb
sudo systemctl daemon-reload
sudo systemctl restart switchyard-etcd-intent.service switchyard-etcd-recovery.service switchyard-serve.service
```

`dpkg` 遇到本地修改过的配置文件会提示保留或替换；选择保留后按新版模板合并新增字段。升级前先备份 `/etc/switchyard` 与 etcd 数据目录。

## ImmortalWrt / OpenWrt 安装

```sh
opkg install switchyard_0.1.0_x86_64.ipk switchyard-node_0.1.0_x86_64.ipk
/etc/init.d/switchyard_fw4 enable
/etc/init.d/switchyard_fw4 start

opkg install switchyard_0.1.0_x86_64.ipk switchyard-control_0.1.0_x86_64.ipk
/etc/init.d/switchyard enable
/etc/init.d/switchyard start
```

控制面安装后编辑 `/etc/config/switchyard` 与 `/etc/switchyard/*.yaml`、`*.json`。etcd 数据目录默认为 `/srv/switchyard/etcd-intent` 和 `/srv/switchyard/etcd-recovery`，保留项见 `/usr/share/doc/switchyard/sysupgrade.conf`。`switchyard-node` 与 `switchyard-control` 可同时安装，先后顺序不限；两者都依赖 `switchyard` 公共包。

升级：

```sh
opkg install switchyard_0.1.0_x86_64.ipk switchyard-node_0.1.0_x86_64.ipk switchyard-control_0.1.0_x86_64.ipk
/etc/init.d/switchyard restart
```

包内配置文件按 OpenWrt 配置文件处理，`opkg` 升级保留本地修改。固件升级前确认 `/etc/sysupgrade.conf` 包含 `/etc/config/switchyard`、`/etc/switchyard/`、`/etc/init.d/switchyard`、`/usr/sbin/switchyard`、`/usr/sbin/etcd` 和 `/srv/switchyard/`。

## 静态二进制

Linux amd64：

```sh
tar xzf switchyard_0.1.0_linux_amd64.tar.gz
sudo install -m 0755 switchyard /usr/local/sbin/switchyard
```

FreeBSD amd64（OPNsense）：

```sh
tar xzf switchyard_0.1.0_freebsd_amd64.tar.gz
sudo install -m 0755 switchyard /usr/local/sbin/switchyard
```

OPNsense 还需安装 [configd 动作](../../internal/platform/opnsense/native/actions_switchyard.conf)、[受管规则脚本](../../internal/platform/opnsense/native/scoped_filter.php)、[rc 恢复服务](../../internal/platform/opnsense/native/switchyard_gateway) 与 [rc.conf 配置](../../internal/platform/opnsense/native/switchyard_gateway.rc.conf)，步骤见 [platform-opnsense.md](platform-opnsense.md)。

升级静态二进制时替换文件并重启对应服务；配置与数据目录不变。

## 可复现构建

```sh
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) make packages
sha256sum -c dist/SHA256SUMS
```

默认的 `SOURCE_DATE_EPOCH` 取当前 HEAD 的提交时间。发布时把实际使用的值写入发布说明；从同一提交重建时显式传入该值，才能得到相同摘要：

```sh
SOURCE_DATE_EPOCH=<发布记录中的值> make packages
sha256sum -c dist/SHA256SUMS
```

cherry-pick、rebase 或重新提交会改变 HEAD 时间，因此不能只依赖默认值复现已发布的包。

构建使用 `-trimpath`、`-buildvcs=false`、固定 `-buildid=` 和 `SOURCE_DATE_EPOCH`。同一提交、同一 Go 与 nFPM 版本应得到相同的二进制和包摘要。`dist/` 已在 `.gitignore` 中。
