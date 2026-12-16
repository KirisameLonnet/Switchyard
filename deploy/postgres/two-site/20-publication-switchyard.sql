-- 在 switchyard 数据库执行（两站相同）：psql -d switchyard -v ON_ERROR_STOP=1 -f 20-publication-switchyard.sql
-- 只发布两站必须一致的全局账户表：
--   switchyard_identity.bootstrap        首个管理员初始化与封闭状态（全局唯一）
--   switchyard_identity.local_accounts   账户、用户名、凭据版本、停用标志
-- local_accounts 使用列清单，只复制 identity_id、username、credential_version、
-- disabled。pending_password_*、completed_password_* 绑定某站的 Kratos 流程与
-- 会话，不得跨站复制。其余表见运维手册的分类，均留在站点本地。
-- 表结构以 internal/adapters/postgres/migrations 001 至 010 为准；两站必须应用相同迁移。
DO $$
BEGIN
  IF to_regclass('switchyard_identity.bootstrap') IS NULL
     OR to_regclass('switchyard_identity.local_accounts') IS NULL THEN
    RAISE EXCEPTION '缺少 switchyard_identity 表，先应用 001 至 010 迁移';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'switchyard_accounts_sy') THEN
    RAISE EXCEPTION '发布 switchyard_accounts_sy 已存在';
  END IF;
END $$;
CREATE PUBLICATION switchyard_accounts_sy FOR TABLE
  switchyard_identity.bootstrap,
  switchyard_identity.local_accounts (identity_id, username, credential_version, disabled)
  WITH (publish = 'insert, update, delete');
GRANT USAGE ON SCHEMA switchyard_identity TO switchyard_repl;
GRANT SELECT ON switchyard_identity.bootstrap, switchyard_identity.local_accounts TO switchyard_repl;
