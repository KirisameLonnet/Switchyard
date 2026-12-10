# etcd 快照与异地备份

两套 etcd（意图权威与恢复权威）各自都是独立集群，必须分别快照、分别复制、分别恢复。本文只描述备份链路；检查点、维护模式与接管属于[维护与独立恢复](recovery.md)的流程，陈旧成员的重加步骤见[版本兼容表第 4 节](compatibility.md#4-etcd-数据目录陈旧时的处置)。

## 组件与职责

| 组件 | 作用 |
| --- | --- |
| `switchyard etcd-backup --config FILE` | 一个周期：读取两个成员的状态、`etcdctl snapshot save`、设 `0600`、算 SHA-256、可选 rsync 复制、按 `keep` 裁剪、原子写指标文件。任一集群失败时以非零退出，另一集群仍照常完成。 |
| `deploy/systemd/switchyard-backup.{service,timer}` | 公司 LXC 与仲裁主机的小时级定时器。`oneshot` 单元，不与 `serve` 共享进程。 |
| `deploy/openwrt/etc/init.d/switchyard` | 宿舍路由器的 procd 脚本按 UCI `config backup` 生成 `/etc/crontabs/root` 中的标记块并重载 cron。 |
| `deploy/native/etc/switchyard/backup.json` | 配置模板，只含路径与标签。 |

备份不使用自定义快照格式：快照由 `etcdctl snapshot save` 产生，恢复由 `etcdutl snapshot restore` 完成，二者都是 etcd 3.6.17 的官方工件。

## 配置

`/etc/switchyard/backup.json`（`0600`，属于 `switchyard` 用户）字段：

| 字段 | 说明 |
| --- | --- |
| `site` | 本成员的 etcd 原生名称（`company`、`dorm`、`nosla-fra`），仅作指标标签；不要按地址推断。 |
| `targets[]` | 固定两项：`intent` 与 `recovery`。每项给 `endpoints` 与可选的 `caPem`、`clientCertFile`、`clientKeyFile`。三项证书要么齐全、要么全缺；启用 mTLS 时端点必须是 `https://`。 |
| `directory` | 本地快照目录，绝对路径；作业会以 `0700` 创建。 |
| `keep` | 每个集群保留的最近快照数，`0` 表示不裁剪；模板取 `24`，即每小时一次保留一天。 |
| `remote` | `host`（ssh 别名或 `user@别名`）、`directory`、`sshKeyFile`、可选 `knownHostsFile` 与 `port`。省略即只做本地快照。 |
| `metricsTextfile` | 写入 icsm-1420 约定的指标文件，通常放在 node_exporter 的 textfile collector 目录；省略则不写。目录须对 `switchyard` 组可写，安装包会建好该目录。 |
| `etcdctl`、`rsync` | 可选，必须为绝对路径；省略时按 `PATH` 查找。 |

复制走 `rsync --archive --checksum --protect-args`，ssh 参数通过 `RSYNC_RSH` 传入，密钥与 `known_hosts` 只以路径出现。配置拒绝相对路径、含空白或 shell 元字符的标签、重复或缺失的 `target`，因此注入不会进入命令行。凭据与目标主机名不进入仓库。

## 指标与告警

作业写三类指标，标签为 `{target="intent|recovery", site="…"}`：

| 指标 | 含义 |
| --- | --- |
| `switchyard_backup_success` | 最近一个周期的快照与复制都成功为 `1`。 |
| `switchyard_backup_offsite_success` | 快照到达另一站点为 `1`；未配置 `remote` 时恒为 `1`。 |
| `switchyard_backup_last_success_timestamp_seconds` | 最近一次完整成功的 Unix 时间。失败周期保留旧值，所以趋势反映的是最近可信备份的年龄。 |
| `switchyard_backup_last_attempt_timestamp_seconds` | 最近一次尝试的 Unix 时间。 |

[基础告警](../../deploy/observability/alerts.yaml)据此定义 `SwitchyardBackupFailed`（`success == 0` 持续 15 分钟）、`SwitchyardBackupStale`（三小时无成功）和 `SwitchyardBackupOffsiteMissing`（配置了远端但未复制成功）。三小时阈值允许两次连续失败，更长的空白意味着链路实际中断，不能把旧文件当作当前备份。

## 部署

Debian LXC 与仲裁主机：

```sh
install -m 0644 deploy/systemd/switchyard-backup.service /etc/systemd/system/
install -m 0644 deploy/systemd/switchyard-backup.timer /etc/systemd/system/
install -m 0600 -o switchyard -g switchyard deploy/native/etc/switchyard/backup.json /etc/switchyard/backup.json
# 按本机修改 site、endpoints、证书与 remote，然后：
systemctl daemon-reload
systemctl enable --now switchyard-backup.timer
systemctl start switchyard-backup.service        # 立即验证一次
journalctl -u switchyard-backup -n 50
```

`switchyard-backup.timer` 每小时触发，附带一分钟随机延迟与 `Persistent=true`（关机错过的周期在下次启动补跑一次，只补一次）。

宿舍路由器：

```uci
config backup 'main'
	option enabled '1'
	option binary '/usr/sbin/switchyard'
	option config_file '/etc/switchyard/backup.json'
	option interval '3600'
```

`interval` 单位为秒，必须是 60 的倍数、至少 300、且能整除一小时（300、600、900、1800、3600）。脚本用 `# switchyard-backup begin/end` 标记块维护 `/etc/crontabs/root`，重复执行不会重复添加；`enabled '0'` 会删除该块。`/etc/crontabs/root` 已加入 `sysupgrade.conf`，升级固件后计划保留；`/etc/config/switchyard` 变化后重新执行 `/etc/init.d/switchyard reload`。

复制目标目录需允许 `switchyard`（路由器上为 root）写入并有足够空间。副本是完整快照文件，不是增量。

## 手工验证一次周期

```sh
switchyard etcd-backup --config /etc/switchyard/backup.json | jq .
etcdutl snapshot status -w json /var/lib/switchyard/backup/intent-*.db | jq .
sha256sum /var/lib/switchyard/backup/*.db
```

输出中的 `clusterId`、`memberId`、`revision` 来自快照服务成员的状态，用于说明确实捕获了某个具体状态，而不是只看文件名。`Copied` 为 `false` 且 `error` 非空时，本地快照仍在，可继续用于原地恢复。

## 恢复演练

`internal/adapters/etcd/backup_restore_drill_test.go` 的 `TestSnapshotRestoreDrill` 是唯一自动化的恢复演练：起两个真实单成员集群，用产品路径写入意图、独立恢复头和节点签名，用 `switchyard/internal/backup` 快照两套集群，停集群、`etcdutl snapshot restore` 到新数据目录、以 `--initial-cluster-state=existing` 重启，然后核对：

1. 意图记录的内容摘要与修订号不变，且恢复后的集群仍接受新的意图提交；
2. 恢复头与发出时逐字节一致（`AuthorityID`、epoch、generation、`IntentClusterID`、`RoutedSigners`），fence 能重新打开 fenced store；
3. 节点签名观测记录仍可读，并可用恢复头中的签名者公钥通过 `Verify`。

需要三个已核对哈希的二进制：

```sh
SWITCHYARD_ETCD_TEST_BINARY=/path/etcd \
SWITCHYARD_ETCDCTL_TEST_BINARY=/path/etcdctl \
SWITCHYARD_ETCDUTL_TEST_BINARY=/path/etcdutl \
go test ./internal/adapters/etcd/ -run TestSnapshotRestoreDrill -count=1 -v
```

三个变量都缺省时测试跳过。运行记录见 [`verification/etcd-backup-restore-2026-12-10.json`](../../verification/etcd-backup-restore-2026-12-10.json)。该演练覆盖单机隔离环境，不覆盖三地网络分裂、真实 rsync 对端和站点级故障切换。

`switchyard audit-restore` 不能用于原地快照恢复的核对：它要求恢复后的 `cluster_id` 与当前意图集群不同，而 `etcdutl snapshot restore` 保留原 `cluster_id`。跨集群搬迁仍按[维护与独立恢复](recovery.md)执行。

## 从快照恢复

1. 确认要恢复的时间点与对应文件，用 `etcdutl snapshot status` 记录 revision 和 hash。
2. 停止该集群的全部成员（systemd 用 `systemctl stop switchyard-etcd-intent`，路由器用 `/etc/init.d/switchyard stop`）。
3. 把旧数据目录整体改名保留，不要就地覆盖。
4. 对每个成员执行 `etcdutl snapshot restore FILE --data-dir NEW --name MEMBER --initial-cluster MEMBER=PEER --initial-advertise-peer-urls PEER --initial-cluster-token TOKEN`，再以 `--initial-cluster-state=existing` 启动。原 `cluster_id` 保留，成员 ID 与端口沿用原配置。
5. 两套集群分别执行，不要用一套的快照恢复另一套。
6. 按[兼容表第 4 节](compatibility.md#4-etcd-数据目录陈旧时的处置)判断成员能否直接重入；需要重加的成员先 `member remove` 再 `member add`。多数派丢失时先恢复公司与仲裁两个站点，再处理宿舍。
7. 恢复后核对：`endpoint status` 的 revision 与快照记录一致或更大；`serve` 能读取意图；`switchyard checkpoint-authority` 与 `audit-restore` 的判断仅用于跨集群场景。若意图与恢复权威来自不同时间点，恢复权威中的 head 会引用旧的意图集群状态，必须按维护流程重新对齐，不能直接启用。
