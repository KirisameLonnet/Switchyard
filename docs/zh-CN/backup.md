# etcd 快照与异地备份

两站对等部署中每个站点都要备份自己的数据，并把备份复制到对端站点：本站两套 etcd（意图权威与恢复权威，各是独立的单成员集群）用 `etcdctl snapshot save`，本站 PostgreSQL 18 的 `kratos` 与 `switchyard` 两个库用 `pg_dump`。站点丢失后，用对端保存的备份重建。本文只描述备份链路；检查点、维护模式与接管属于[维护与独立恢复](recovery.md)的流程。

站间复制不能代替备份：复制会把误删与损坏也同步到对端，而且站点重建后需要的是某个时间点的可信副本。

## 组件与职责

| 组件 | 作用 |
| --- | --- |
| `switchyard etcd-backup --config FILE` | 一个周期：读取两个成员的状态、`etcdctl snapshot save`、设 `0600`、算 SHA-256、可选 rsync 复制、按 `keep` 裁剪、原子写指标文件。任一集群失败时以非零退出，另一集群仍照常完成。 |
| `deploy/systemd/switchyard-backup.{service,timer}` | 本站 etcd 快照的小时级定时器。`oneshot` 单元，不与 `serve` 共享进程。 |
| `deploy/native/usr/sbin/switchyard-pg-backup`、`deploy/systemd/switchyard-pg-backup.{service,timer}` | 本站 PostgreSQL 的 `pg_dump`（两库，custom 格式）、`pg_restore --list` 自检、sha256、rsync 复制与保留策略，另按同样的份数裁剪对端复制来的目录。配置模板是 `deploy/native/etc/switchyard/pg-backup.env`。 |
| `deploy/openwrt/etc/init.d/switchyard` | 宿舍路由器的 procd 脚本按 UCI `config backup` 生成 `/etc/crontabs/root` 中的标记块并重载 cron。 |
| `deploy/native/etc/switchyard/backup.json` | 配置模板，只含路径与标签。 |

备份不使用自定义快照格式：快照由 `etcdctl snapshot save` 产生，恢复由 `etcdutl snapshot restore` 完成，二者都是 etcd 3.6.17 的官方工件。

## 配置

`/etc/switchyard/backup.json`（`0600`，属于 `switchyard` 用户）字段：

| 字段 | 说明 |
| --- | --- |
| `site` | 本站的站点标签（与 `serve` 的 `siteReplication.siteId` 保持一致），仅作指标标签；不要按地址推断。 |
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

Debian LXC：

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

宿舍路由器（etcd 备份与 PostgreSQL 备份各一块 UCI 配置，PostgreSQL 一块错开 7 分钟）：

```uci
config backup 'etcd_snapshot'
	option enabled '1'
	option binary '/usr/sbin/switchyard'
	option config_file '/etc/switchyard/backup.json'
	option interval '3600'

config pgbackup 'pg_dump'
	option enabled '1'
	option binary '/usr/sbin/switchyard-pg-backup'
	option config_file '/etc/switchyard/pg-backup.env'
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

三个变量都缺省时测试跳过。运行记录见 [`verification/etcd-backup-restore-2026-12-10.json`](../../verification/etcd-backup-restore-2026-12-10.json)。该演练覆盖单机隔离环境，不覆盖站间网络分裂、真实 rsync 对端和站点级故障切换。

`switchyard audit-restore` 不能用于原地快照恢复的核对：它要求恢复后的 `cluster_id` 与当前意图集群不同，而 `etcdutl snapshot restore` 保留原 `cluster_id`。跨集群搬迁仍按[维护与独立恢复](recovery.md)执行。

## 两站互备配置要点

1. 站点标签、各自的 `remote.host` 和目录互为镜像。站点 A 的 `backup.json` 里 `remote.directory` 是对端上放 A 的备份的目录，例如 `/srv/switchyard/peer-backup/site-a`；站点 B 对称。`pg-backup.env` 的 `PG_BACKUP_REMOTE_DIR` 填同一个目录，两种备份落在同一处。
2. 对端没有裁剪发送方文件的权限，所以每站在 `PG_BACKUP_RECEIVED_DIR` 填对端放来备份的目录，由 `switchyard-pg-backup` 按同样的 `PG_BACKUP_KEEP` 裁剪它（含 etcd 快照与 `.sha256`）。它就是对端 `remote.directory` 与 `PG_BACKUP_REMOTE_DIR` 指向的那个目录（例如站点 B 上的 `/srv/switchyard/peer-backup/site-a`）。
3. 站点之间的 ssh 用只能写备份目录的专用账号与密钥（建议在 `authorized_keys` 里加 `restrict` 与 `command="rrsync ..."`），`known_hosts` 固定对端主机密钥。
4. PostgreSQL 备份账号只需对两库有 `SELECT`（例如 `pg_read_all_data`），口令在 `PGPASSFILE` 指向的文件里，不进 `pg-backup.env` 或命令行。
5. 指标沿用 `switchyard_backup_*`，PostgreSQL 的 `target` 是 `postgres_kratos`、`postgres_switchyard`；告警规则已覆盖。写入单独的 textfile，不与 etcd 作业互相覆盖。

保留策略：本站每个目标保留最近 `keep`（模板 24，即一天的小时备份）份，对端复制来的目录同样裁剪。需要更长的保留（例如每日保留七天）时，再加一个 `PG_BACKUP_KEEP` 和计划不同的作业，目录分开，不要共用同一目录。

## 本机演练记录

以下是在隔离的单机环境（etcd 3.6.17；没有 `pg_dump`，见下）做的演练，不覆盖真实对端与网络：

- etcd：起一个单成员集群，写入意图与 `<root>-site-replication/` 的 `meta`、`conflict` 记录，`etcdctl snapshot save` 后停止、把数据目录整个移走，`etcdutl snapshot restore` 到新目录，以 `--initial-cluster-state=existing` 启动。恢复后意图与两类侧车记录全部读回，且集群接受新写入。
- `switchyard-pg-backup`：用 `pg_dump`、`pg_restore`、`rsync` 的替身脚本，验证每库一个文件加 `.sha256`、保留份数裁剪、对端接收目录的裁剪与孤儿校验文件清理、单库失败时退出码为 1 且指标 `success=0` 同时保留旧的成功时间戳。
- **没有做**：真实 `pg_dump`/`pg_restore` 对 PostgreSQL 18 的往返（本机只有缺少这两个工具的内嵌二进制）、真实 rsync/ssh 对端、wrtdorm 上的运行。

## 从快照恢复一站并重新加入站间复制

适用于一站的 etcd 或 PostgreSQL 数据丢失、损坏或整站重建。对端站点此时继续服务，不要停。

### etcd（两套分别执行）

1. 确认要恢复的时间点与文件（本站的最近快照，或对端 `peer-backup` 目录里的副本），用 `etcdutl snapshot status` 记录 revision 和 hash，核对 `.sha256`。
2. 停止本站该套 etcd 与 `serve`（systemd：`systemctl stop switchyard-serve switchyard-etcd-intent`；路由器：`/etc/init.d/switchyard stop`）。
3. 旧数据目录整体改名保留，不要就地覆盖。
4. 执行 `etcdutl snapshot restore FILE --data-dir NEW --name MEMBER --initial-cluster MEMBER=PEER --initial-advertise-peer-urls PEER --initial-cluster-token TOKEN`，再以 `--initial-cluster-state=existing` 启动。两套集群分别执行，不要用一套的快照恢复另一套。
5. 意图 etcd 的快照包含侧车元数据 `<root>-site-replication/`（版本向量与冲突区），它随快照一起恢复，不需要单独处理。恢复后的元数据只到快照时刻：快照之后本站做过、已复制到对端的变更在对端仍在；快照之后本站做过、尚未复制的变更丢失。
6. 若意图与恢复权威来自不同时间点，恢复权威中的 head 会引用旧的意图集群状态，必须按[维护流程](recovery.md)重新对齐，不能直接启用。
7. 启动本站 `serve`。站点复制器重连对端后做全量对账：版本被对端支配的本站对象由对端版本覆盖，本站版本支配的向对端复制，并发的进入冲突区并显式报告，由人工裁定。观察 `switchyard_events_total{component="site_replication"}` 与连接状态，直到连接建立、冲突区为空或已处理。

### PostgreSQL

1. 在存活的对端站点上，按[站点重建后重新加入](postgres-replication.md#一站重建后重新加入)处理订阅和复制槽，避免旧槽位堆积 WAL。
2. 本站建空库：用 `pg_restore --create --dbname=postgres` 或先 `CREATE DATABASE` 再 `pg_restore --dbname=kratos`（`switchyard` 库同理），两库来自同一个备份周期的文件。恢复的数据库带有旧的订阅与槽位记录，先 `DROP SUBSCRIPTION`（必要时先 `ALTER SUBSCRIPTION ... DISABLE` 并 `SET (slot_name = NONE)`）。
3. 然后按 [postgres-replication.md](postgres-replication.md) 的“初始化顺序”和“一站重建后重新加入”重新建立复制。两个站点的账户数据谁更新要先比对；备份之后本站独有的账户修改不会保留，除非先导入存活站点。
4. 重启 Kratos 与 `serve`，确认账户复制监控恢复健康。

### 整站重建

站点整体丢失时先建 etcd 与 PostgreSQL，再按上面两节恢复，最后启动 Kratos 和 `serve`；顺序与原生部署一致：etcd → PostgreSQL 18 → Kratos → `serve`。

## 手工恢复核对

恢复后核对：`endpoint status` 的 revision 与快照记录一致或更大；`serve` 能读取意图；`switchyard checkpoint-authority` 与 `audit-restore` 仅用于跨集群场景。
