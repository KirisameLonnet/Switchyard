-- 在两站各自的 PostgreSQL 实例中以超级用户执行一次（psql -d postgres）。
-- 用法：psql -v ON_ERROR_STOP=1 -v repl_password="$(cat /path/to/pw)" -f 00-role.sql
-- 复制账号只给 REPLICATION 与发布表的 SELECT；订阅由本站 DBA 以超级用户创建。
\set ON_ERROR_STOP on
SELECT format('CREATE ROLE switchyard_repl LOGIN REPLICATION PASSWORD %L', :'repl_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'switchyard_repl')
\gexec
