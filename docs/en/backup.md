# etcd snapshots and off-site backup

The intent authority and the recovery authority are separate clusters. Each is snapshotted, copied and restored on its own. This page covers the backup chain only; maintenance, checkpoints and takeover belong to [Maintenance and independent recovery](recovery.md), and re-adding a member whose data directory is stale is in [section 4 of the compatibility table](../zh-CN/compatibility.md#4-etcd-数据目录陈旧时的处置).

## Components

| Component | Role |
| --- | --- |
| `switchyard etcd-backup --config FILE` | One cycle: read both members' status, run `etcdctl snapshot save`, set `0600`, hash with SHA-256, optionally copy with rsync, prune to `keep`, and atomically write the metrics file. A failure on one cluster exits non-zero but still finishes the other. |
| `deploy/systemd/switchyard-backup.{service,timer}` | Hourly timer for the etcd snapshots of this site (PostgreSQL is covered by `switchyard-pg-backup`, see the zh-CN manual). A `oneshot` unit, not a `serve` process. |
| `deploy/openwrt/etc/init.d/switchyard` | On the dorm router the procd script derives a marked block in `/etc/crontabs/root` from the UCI `config backup` section and reloads cron. |
| `deploy/native/etc/switchyard/backup.json` | Configuration template containing paths and labels only. |

No custom snapshot format exists: `etcdctl snapshot save` writes it and `etcdutl snapshot restore` restores it, both official etcd 3.6.17 tools.

## Configuration

`/etc/switchyard/backup.json` (`0600`, owned by the `switchyard` user):

| Field | Meaning |
| --- | --- |
| `site` | Site label (keep it equal to serve `siteReplication.siteId`), used as a metric label only. Never inferred from an address. |
| `targets[]` | Exactly two: `intent` and `recovery`. Each gives `endpoints` and optionally `caPem`, `clientCertFile`, `clientKeyFile`. The three TLS fields are all-or-none, and mTLS requires `https://` endpoints. |
| `directory` | Absolute local snapshot directory, created `0700`. |
| `keep` | Snapshots kept per cluster; `0` disables pruning. The template uses `24`, one day at hourly cadence. |
| `remote` | `host` (an ssh alias or `user@alias`), `directory`, `sshKeyFile`, optional `knownHostsFile` and `port`. Omitting it keeps snapshots local only. |
| `metricsTextfile` | Textfile collector path for the icsm-1420 metrics, normally node_exporter's textfile directory; omitted means no metrics file. The directory must be group-writable by `switchyard`; the package creates it. |
| `etcdctl`, `rsync` | Optional absolute paths; otherwise resolved from `PATH`. |

Copies use `rsync --archive --checksum --protect-args`; ssh flags travel through `RSYNC_RSH`, and the key and `known_hosts` appear only as paths. The job rejects relative paths, labels with whitespace or shell metacharacters, and duplicate or missing `target` entries, so injection cannot reach a command line. Credentials and destination host names stay out of the repository.

## Metrics and alerts

Three families are written with labels `{target="intent|recovery", site="…"}`:

| Metric | Meaning |
| --- | --- |
| `switchyard_backup_success` | `1` when the last cycle's snapshot and copy both succeeded. |
| `switchyard_backup_offsite_success` | `1` when the snapshot reached the other site; always `1` without a `remote`. |
| `switchyard_backup_last_success_timestamp_seconds` | Unix time of the last fully successful cycle. A failed cycle keeps the old value, so the series shows the age of the newest trustworthy backup. |
| `switchyard_backup_last_attempt_timestamp_seconds` | Unix time of the last attempt. |

The [base alerts](../../deploy/observability/alerts.yaml) define `SwitchyardBackupFailed` (`success == 0` for 15 minutes), `SwitchyardBackupStale` (no success for three hours) and `SwitchyardBackupOffsiteMissing` (a remote is configured but the copy failed). Three hours tolerates two consecutive failures; a longer gap means the chain is down, and an old file is not a current backup.

## Deployment

Debian LXC:

```sh
install -m 0644 deploy/systemd/switchyard-backup.service /etc/systemd/system/
install -m 0644 deploy/systemd/switchyard-backup.timer /etc/systemd/system/
install -m 0600 -o switchyard -g switchyard deploy/native/etc/switchyard/backup.json /etc/switchyard/backup.json
# set site, endpoints, certificates and remote for this host, then:
systemctl daemon-reload
systemctl enable --now switchyard-backup.timer
systemctl start switchyard-backup.service        # verify one cycle now
journalctl -u switchyard-backup -n 50
```

The timer fires hourly with a one-minute randomized delay and `Persistent=true`: a cycle missed while the host was down runs once at the next start, and only once.

Dorm router:

```uci
config backup 'etcd_snapshot'
	option enabled '1'
	option binary '/usr/sbin/switchyard'
	option config_file '/etc/switchyard/backup.json'
	option interval '3600'
```

`interval` is in seconds; it must be a multiple of 60, at least 300, and divide an hour (300, 600, 900, 1800, 3600). The script maintains a `# switchyard-backup begin/end` block in `/etc/crontabs/root`, so repeated runs do not duplicate the entry, and `enabled '0'` removes it. `/etc/crontabs/root` is listed in `sysupgrade.conf`, so the schedule survives firmware upgrades; re-run `/etc/init.d/switchyard reload` after changing `/etc/config/switchyard`.

The destination directory must be writable by `switchyard` (root on the router) with room for full snapshot files; copies are not incremental.

## Verifying one cycle by hand

```sh
switchyard etcd-backup --config /etc/switchyard/backup.json | jq .
etcdutl snapshot status -w json /var/lib/switchyard/backup/intent-*.db | jq .
sha256sum /var/lib/switchyard/backup/*.db
```

`clusterId`, `memberId` and `revision` come from the member that served the snapshot, which shows a specific state was captured rather than only a file name. When `Copied` is `false` with a non-empty `error`, the local snapshot still exists and can be restored in place.

## Restore drill

`TestSnapshotRestoreDrill` in `internal/adapters/etcd/backup_restore_drill_test.go` is the automated drill: it starts two real single-member clusters, writes intent, the independent recovery head and a node signature through the product paths, snapshots both clusters with `switchyard/internal/backup`, stops them, runs `etcdutl snapshot restore` into new data directories, restarts with `--initial-cluster-state=existing`, and checks that

1. the intent record keeps its content digest and revision, and the restored cluster accepts a new commit;
2. the restored head is byte-identical to the issued one (`AuthorityID`, epoch, generation, `IntentClusterID`, `RoutedSigners`) and the fence reopens the fenced store;
3. the node signature record is still readable and verifies with the signer from the restored head.

It needs three hash-checked binaries:

```sh
SWITCHYARD_ETCD_TEST_BINARY=/path/etcd \
SWITCHYARD_ETCDCTL_TEST_BINARY=/path/etcdctl \
SWITCHYARD_ETCDUTL_TEST_BINARY=/path/etcdutl \
go test ./internal/adapters/etcd/ -run TestSnapshotRestoreDrill -count=1 -v
```

The test skips when any variable is missing. The run record is [`verification/etcd-backup-restore-2026-12-10.json`](../../verification/etcd-backup-restore-2026-12-10.json). The drill covers a single-host isolated environment; it does not cover inter-site partitions, a real rsync peer or site-level failover.

`switchyard audit-restore` cannot check an in-place snapshot restore: it requires the restored `cluster_id` to differ from the current intent cluster, while `etcdutl snapshot restore` preserves the original `cluster_id`. Cross-cluster migration still follows [Maintenance and independent recovery](recovery.md).

## Restoring from a snapshot

1. Pick the point in time and file; record revision and hash with `etcdutl snapshot status`.
2. Stop every member of that cluster (`systemctl stop switchyard-etcd-intent`, or `/etc/init.d/switchyard stop` on the router).
3. Rename the old data directory aside; never restore over it.
4. For each member run `etcdutl snapshot restore FILE --data-dir NEW --name MEMBER --initial-cluster MEMBER=PEER --initial-advertise-peer-urls PEER --initial-cluster-token TOKEN`, then start with `--initial-cluster-state=existing`. The original `cluster_id` is preserved and member IDs and ports stay as configured.
5. Restore the two clusters separately; never restore one from the other's snapshot.
6. Use [section 4 of the compatibility table](../zh-CN/compatibility.md#4-etcd-数据目录陈旧时的处置) to decide whether a member can rejoin directly; a member that cannot is removed with `member remove` and re-added with `member add`. Each site runs its own single-member clusters, so a lost data directory is restored from a snapshot and the site replicator then reconciles with the peer; see the zh-CN backup manual.
7. After the restore, check that `endpoint status` reports the snapshot revision or later, that `serve` can read intent, and that `checkpoint-authority` and `audit-restore` are only used for cross-cluster cases. If intent and the recovery authority come from different points in time, the head in the recovery authority references the older intent state; realign through the maintenance flow instead of activating it.
