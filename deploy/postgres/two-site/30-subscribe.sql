-- 创建订阅（在订阅方数据库、超级用户下执行）。变量全部由命令行传入，文件内不含地址与口令：
--   psql -d DATABASE -v ON_ERROR_STOP=1 \
--     -v sub_name=sub_kratos_from_peer -v pub_name=switchyard_accounts \
--     -v peer_conninfo='host=PEER_ADDRESS port=5432 dbname=kratos user=switchyard_repl sslmode=verify-full sslrootcert=/etc/switchyard/pki/pg-ca.crt sslcert=... sslkey=...' \
--     -v copy_data=true -f 30-subscribe.sql
-- 口令由 ~/.pgpass 或 PGPASSFILE 提供，不要写进 peer_conninfo。
--
-- origin = none：只接收对端本地产生的变更，不转发对端从第三方复制来的变更，
--   这是双向复制不回环的关键。
-- disable_on_error = false：应用出错时订阅不停止。对端停机等连接类错误在对端恢复后自动续传；
--   冲突由 PostgreSQL 18 的 pg_stat_subscription_stats.confl_* 计数记录，serve 的监控据此告警。
--   不能用 disable_on_error = true：它会在对端短暂停机时也停用订阅，恢复后不再续传。
--   需要 PostgreSQL 18 与 track_commit_timestamp = on（检测 update_origin_differs 冲突）。
-- 订阅名在整个集群内必须唯一（监控按名字查询）：本方案固定为
--   sub_kratos_from_peer、sub_switchyard_from_peer。
CREATE SUBSCRIPTION :"sub_name"
  CONNECTION :'peer_conninfo'
  PUBLICATION :"pub_name"
  WITH (origin = none, copy_data = :copy_data, disable_on_error = false,
        streaming = parallel, failover = false, password_required = true);
