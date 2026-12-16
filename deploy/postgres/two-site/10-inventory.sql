-- 只读盘点，在 switchyard 与 kratos 两个数据库分别执行：
--   psql -d DATABASE -f 10-inventory.sql
-- 列出所有普通表及其复制标识。没有主键且复制标识为 default 的表不能发布
-- UPDATE/DELETE；这些表必须留作站点本地，或先改成 REPLICA IDENTITY FULL / 加主键。
SELECT n.nspname AS schema, c.relname AS "table",
       CASE c.relreplident WHEN 'd' THEN 'default' WHEN 'f' THEN 'full' WHEN 'i' THEN 'index' ELSE 'nothing' END AS replica_identity,
       EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indisprimary) AS has_primary_key
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
ORDER BY has_primary_key, n.nspname, c.relname;
