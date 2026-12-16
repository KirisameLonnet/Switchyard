# 两站账户复制

公司与宿舍各有一套 PostgreSQL 18、Kratos 和 `serve`。两站用 PostgreSQL 原生双向逻辑复制同步账户与凭据，使一站创建账户或修改密码后，另一站可用新凭据登录；任一站停止时另一站仍可登录，因为登录只依赖本站的 Kratos 与 PostgreSQL。会话、登录流程等只在本站有效。

脚本位于 [deploy/postgres/two-site](../../deploy/postgres/two-site)，不含真实地址和口令，地址与连接串由命令行变量传入。

## 复制范围

PostgreSQL 中有两个数据库：`kratos`（Kratos 自己的表）和 `switchyard`（`switchyard_identity`、`switchyard_audit` 模式）。逻辑复制按数据库建立，所以各有一个发布和一个订阅，两库之间没有跨库事务保证（见[已知限制](#已知限制)）。

### 复制：两站必须一致

| 数据库 | 表 | 说明 |
| --- | --- | --- |
| `kratos` | `identities`、`identity_credentials`、`identity_credential_identifiers`、`identity_verifiable_addresses`、`identity_recovery_addresses` | 身份、密码哈希、登录标识、验证与恢复地址。均有主键。 |
| `switchyard` | `switchyard_identity.bootstrap` | 首个管理员初始化与封闭状态，全局唯一。 |
| `switchyard` | `switchyard_identity.local_accounts`（仅 `identity_id`、`username`、`credential_version`、`disabled` 四列） | 账户与凭据版本。改密码递增 `credential_version`，对端据此使旧会话登记失效。 |

### 站点本地：不复制

| 数据库 | 表 | 理由 |
| --- | --- | --- |
| `kratos` | `sessions`、`session_devices`、`session_token_exchanges` | 会话只在本站；`serve` 的 `ory.whoami` 必须指向本机回环地址的 Kratos（代码拒绝非回环地址），不依赖对端。 |
| `kratos` | `selfservice_*_flows`、`continuity_containers`、`identity_recovery_codes`、`identity_verification_codes`、`identity_login_codes`、`identity_registration_codes` 及对应令牌表、`courier_messages`、`courier_message_dispatches` | 流程、一次性码与待发邮件绑定发起它的站点与浏览器。 |
| `kratos` | `networks`、`identity_credential_types`、`schema_migration` | 种子或迁移记录，不靠复制维护；次站由首站导出建立，使 `nid` 与凭据类型 ID 相同（见初始化）。 |
| `switchyard` | `local_session_admissions`、`session_realm` | Switchyard 会话登记，只在本站。 |
| `switchyard` | `local_password_resets`、`local_account_creation_operations`、`local_account_access_operations` | 进行中的操作日志，绑定本站 Kratos 流程；`session_ciphertext` 由本站密钥加密。 |
| `switchyard` | `local_accounts` 的 `pending_password_*`、`completed_password_*` 列 | 同上，列清单排除。 |
| `switchyard` | `login_rate_state`、`login_rate_buckets` | 登录节流按站计数。 |
| `switchyard` | `authorization_tenants`、`authorization_operations` | 不确定，暂留本地：快照携带 `authority_epoch` 与按站递增的 `auth_revision`，`preparation_revision` 是各站自己的 IDENTITY 序列，复制会撞号。授权的跨站一致性随意图复制处理，不通过本复制。 |
| `switchyard` | `switchyard_audit.events` | 不确定，暂留本地：主键 `(tenant_id, event_id)` 不含站点，两站可能同键；审计合并由“站点加站内序号”的追加记录复制处理。 |

### 没有主键的表

逻辑复制发布 UPDATE 和 DELETE 要求主键或 `REPLICA IDENTITY`。上面复制的表均有主键，其余未发布。运行 `10-inventory.sql` 可在两个库里列出所有表是否有主键；Kratos 升级后若新增了需复制的无主键表，必须先加主键或设 `REPLICA IDENTITY FULL`，否则发布这张表后对端的 UPDATE 和 DELETE 会在源端报错。

### 约束与取舍

- 订阅端应用变更时不触发触发器，外键不被检查。本站独有的会话行引用的身份若被对端删除，会话不会被级联清理；Kratos 查不到身份，`whoami` 返回未登录，之后可手工清理孤儿行。
- 发布的 `local_accounts` 唯一约束 `username` 与 Kratos 的登录标识唯一约束，在两站同时创建同名账户时会冲突，这正是要报告的冲突，不做自动合并。
- `ory.principalBinding` 两站必须相同，账户标识才能在对端解析。

## 前置条件

两站 PostgreSQL 18，参数见 [postgresql-replication.conf](../../deploy/postgres/two-site/postgresql-replication.conf)：`wal_level = logical`（需重启）、`track_commit_timestamp = on`（PostgreSQL 18 检测更新冲突所需，需重启）、足够的复制槽位与 worker、`max_slot_wal_keep_size` 限制对端长时间离线时 WAL 的堆积。复制账号 `switchyard_repl` 由 `00-role.sql` 创建，仅有 `REPLICATION` 与被发布表的 `SELECT`；`pg_hba.conf` 只开放对端地址、要求 `hostssl` 与 `scram-sha-256`，口令放在 `PGPASSFILE`，不写入连接串。两站间的网络通路是现有站间链路，复制不新建隧道。

## 初始化顺序

设首站为 A（已有账户数据，通常是已上线的一站），次站为 B。步骤中 B 的账户写入必须暂停：B 的 `serve` 和 Kratos 保持停止，直到最后一步结束。

1. 两站应用相同的 Switchyard 迁移 001 至 010。A 的 Kratos 迁移完成后，用 `pg_dump` 导出 A 的 Kratos 库结构，以及 `networks`、`identity_credential_types` 两表的数据，导入 B 的空 `kratos` 库。B 不要自行运行 Kratos 迁移，否则 `nid` 与凭据类型 ID 不同，B 的 Kratos 看不到复制来的身份。
2. 两站各运行 `00-role.sql`、`20-publication-kratos.sql`、`20-publication-switchyard.sql`。脚本核对表存在且有主键，不符则报错。
3. B 订阅 A，初始数据拷贝：`30-subscribe.sql`，`copy_data=true`。两个库各一次，订阅名固定为 `sub_kratos_from_peer`（发布 `switchyard_accounts`）与 `sub_switchyard_from_peer`（发布 `switchyard_accounts_sy`）。B 上被订阅的表在此时必须是空的。
4. 等 `pg_subscription_rel` 中 B 的表全部为 `r`（ready），且 A、B 行数一致。
5. A 订阅 B：`30-subscribe.sql`，`copy_data=false`。B 此时没有独有数据，无需拷贝；`origin = none` 保证 B 从 A 收到的行不会再被 A 收回。
6. 启动 B 的 Kratos 和 `serve`，在 `serve` 配置中加入监控（见下）。

订阅参数：`origin = none` 是双向不回环的关键；`disable_on_error = false`，应用出错时订阅不停止：对端停机等连接类错误在对端恢复后自动续传，冲突由 PostgreSQL 18 的 `confl_*` 统计计数记录。不要改为 `true`，否则对端短暂停机也会使订阅停用且恢复后不再续传。

部署提示：宿舍的 wrtdorm（ImmortalWrt，musl）上运行 PostgreSQL 18 需要 musl 构建的二进制，获取方式与验证步骤见[部署手册](deployment.md#wrtdorm-上的-postgresql-18)（未在 wrtdorm 验证）。

验证脚本 [verify-two-site.sh](../../deploy/postgres/two-site/verify-two-site.sh) 在本机建立两个一次性 PostgreSQL 18 实例，按同样顺序建立复制，并检查双向可见、会话表不复制、对端停机时监控报中断且恢复后自动续传、两站先后修改同一行时保持健康、并发更新同一行时由摘要比对报冲突、同主键并发插入时由计数报冲突、双方删除冲突行后订阅恢复。找不到 PostgreSQL 18 二进制时跳过。该脚本使用 Kratos 身份表的最小替身，不能代替真实 Kratos 的登录验证。

## 冲突监控

在 `serve` 配置中加入：

```json
"accountReplication": {
  "subscriptions": ["sub_kratos_from_peer", "sub_switchyard_from_peer"],
  "interval": "15s",
  "peers": {
    "sub_kratos_from_peer": {
      "localDsn": "host=127.0.0.1 dbname=kratos user=switchyard_ro passfile=/etc/switchyard/pgpass",
      "peerDsn": "host=PEER_ADDRESS dbname=kratos user=switchyard_ro sslmode=verify-full passfile=/etc/switchyard/pgpass"
    },
    "sub_switchyard_from_peer": {
      "peerDsn": "host=PEER_ADDRESS dbname=switchyard user=switchyard_ro sslmode=verify-full passfile=/etc/switchyard/pgpass"
    }
  }
}
```

`serve` 每个周期读取本站 `pg_subscription`、`pg_stat_subscription` 与 `pg_stat_subscription_stats`（`confl_*` 列需要 PostgreSQL 18，读取失败是错误，不当作 0），并对配置了 `peers` 的订阅比对两站数据，不跳过任何事务。判定：

- **账户复制冲突（计数）**：会阻塞应用的计数 `confl_insert_exists`、`confl_update_exists`、`confl_multiple_unique_conflicts` 之和大于零。基线为零：运维处理完毕后执行 `pg_stat_reset_subscription_stats` 清零，告警才会结束；`serve` 重启后未清零的冲突仍会告警。`confl_update_origin_differs`、`confl_update_missing`、`confl_delete_origin_differs`、`confl_delete_missing` 不告警：一站创建、另一站随后修改同一行这类先后修改也会让 `update_origin_differs` 增长，两站数据是一致的。它们的增长只记为事件 `event="informational"`。
- **账户复制冲突（分叉）**：配置了 `peers` 时，每个周期对该订阅发布涉及的每张表（`pg_publication_tables`，按其发布列），按主键对已发布列计算 md5，先比整表摘要，不同再逐行比对，与对端对比。同一行（内容不同，或只在一站存在）连续两个周期不同才报冲突，避免把复制延迟当作分叉。日志只给出表名与主键，不含行内容和凭据哈希。冲突事件为 `switchyard_events_total{component="account-replication",event="conflict"}`。
- **账户复制中断**：订阅不存在、被停用，连续两个周期没有运行的应用进程，或对端无法读取（此时不做比对）。记录事件 `event="interrupted"`。
- 只有 `apply_error_count` 增长而冲突计数不变，不判冲突：这是连接类错误（例如对端停机），报中断，对端恢复后自动续传并恢复健康。

`peers` 的键是订阅名，`peerDsn` 是对端同一数据库的只读连接，连接以只读事务运行，需要对被发布表有 `SELECT`（`switchyard_repl` 已有，也可另建只读账号）；Kratos 订阅的表在 `kratos` 库，需要再给 `localDsn`，其余订阅省略则用 `serve` 已有的库连接。DSN 不得含口令，用 `passfile=` 指向 PGPASSFILE 格式的文件。摘要比对只读，不改任何数据。


问题持续期间每个周期都记录一次事件，告警规则 `SwitchyardAccountReplicationConflict` 与 `SwitchyardAccountReplicationInterrupted` 因而持续触发，直到问题解决。同时存在冲突与中断时报冲突。读取 PostgreSQL 失败不记为复制事件，数据库不可用由就绪探针报告。

## 冲突处理

冲突的原因通常是两站在复制到达前修改了同一行，最常见是两站同时创建同名账户或同时改同一账户的密码。订阅不会停止，两站各自继续用自己的数据登录，差异保持到人工处理完毕。

**并发更新同一行**：两站最终分叉，各自得到对方的值，订阅不停止、计数器也不报；由摘要比对发现，两站的监控各报冲突，详情给出表与主键。

1. 在两站按主键查询该行并比对，决定保留哪一份：

   ```sql
   SELECT * FROM switchyard_identity.local_accounts WHERE identity_id = 'UUID';
   ```

   Kratos 的身份还要比对 `identity_credentials` 的 `config`（密码哈希）与 `identities` 的 `traits`。
2. 在一站重写选定的值（会复制到对端并覆盖），等待对端显示相同内容。
3. 两站一致后，下一个周期的摘要比对相同，告警自动恢复，不需要重置统计。

**同主键并发插入**（`confl_insert_exists`）：两站各自的插入都被对端拒绝，应用进程反复重启，`apply_error_count` 持续增长。两站各自删除这行（或改成主键不同的内容），订阅随即自动恢复应用，两站收敛后按选定的值在一站重新写入，复制到对端。验证脚本实际做了这条路径：两站各删该行，两个订阅的应用进程恢复，两站该行均为空，清零计数后监控健康，再在 A 重新写入，B 收到。只在一站删除没有测过；该删除会排在对端被卡住的插入之后，不能假定它足以解除另一站的阻塞。最后两站各自执行 `SELECT pg_stat_reset_subscription_stats(oid) FROM pg_subscription WHERE subname = '订阅名';`，告警才结束。

不要使用 `ALTER SUBSCRIPTION ... SKIP`，除非确认可以丢弃该事务：**跳过会丢掉整个事务，不只是冲突的那一行**，同一事务的其他变更（例如同时写入的凭据行）也不会应用，两站会因此永久不一致。系统不会自动跳过。

## 一站重建后重新加入

站点丢失数据库、从备份恢复或重建后，复制槽位和订阅状态与对端不匹配，应当作新站重新加入，不要在旧状态上续用。

1. 在存活的站（设为 A）上删除指向重建站的订阅（如已无连接，先 `ALTER SUBSCRIPTION ... DISABLE`、`ALTER SUBSCRIPTION ... SET (slot_name = NONE)`、`DROP SUBSCRIPTION`），并在重建站 B 对应的发布端删除遗留的复制槽 `pg_drop_replication_slot`，避免旧槽位堆积 WAL。
2. 重建站从“初始化顺序”第 1 步重新开始，A 为首站：重建站 B 的账户表必须是空的，B 的 Kratos 与 `serve` 保持停止。B 重建期间在 B 上做过的账户修改不会保留。
3. 若重建站 B 其实有较新的账户数据（例如从较新的备份恢复，A 上反而缺这些账户），先在两站比对，把需要保留的数据导入存活站，再清空 B 并重新加入。
4. 恢复备份的站点在加入前必须先使旧订阅作废：从备份恢复出的数据库带有旧的订阅与槽位记录，`DROP SUBSCRIPTION` 后再创建。

对端离线期间，另一站的复制槽保留 WAL，上限为 `max_slot_wal_keep_size`；超过后槽位失效，订阅报错，同样按本节重新加入。

## 已知限制

- `kratos` 与 `switchyard` 是两个独立订阅，没有跨库事务保证：新账户在对端可能短暂出现有身份但没有 `local_accounts` 行，此时登录被拒绝，几秒后自行恢复。
- 复制是异步的：一站创建账户后，对端在复制到达前不可用该账户登录，窗口通常为秒级；站间链路中断时该窗口持续到恢复。
- 同时在两站改同一账户的密码，或同时创建同名账户，必然产生冲突，系统只报告，不自动裁决。
- 表清单按 Kratos 26.2.0 固定，升级 Kratos 后需重新核对（`10-inventory.sql` 与 `20-publication-kratos.sql` 的表检查）。
- `verify-two-site.sh` 需要本机有 PostgreSQL 18 二进制，且只验证 PostgreSQL 一层；对真实 Kratos 的跨站登录需要在两站环境中另行验证，尚未做。
