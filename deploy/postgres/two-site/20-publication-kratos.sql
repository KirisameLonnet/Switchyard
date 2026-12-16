-- 在 kratos 数据库执行（两站相同）：psql -d kratos -v ON_ERROR_STOP=1 -f 20-publication-kratos.sql
-- 只发布身份与凭据。会话、各类流程、验证码、courier、continuity 全部留在站点本地。
-- 表名按 Kratos 26.2.0 的迁移固定；升级 Kratos 后须重新核对本列表（见运维手册）。
-- identity_credential_types 与 networks 是两站必须一致的种子数据，但不通过复制维护：
-- 次站数据库由首站的 pg_dump 建立（见手册），保证 nid 与凭据类型 ID 相同。
DO $$
DECLARE
  t text;
  missing text[] := '{}';
  nopk text[] := '{}';
  wanted text[] := ARRAY[
    'identities',
    'identity_credentials',
    'identity_credential_identifiers',
    'identity_verifiable_addresses',
    'identity_recovery_addresses'];
BEGIN
  FOREACH t IN ARRAY wanted LOOP
    IF to_regclass('public.' || t) IS NULL THEN
      missing := missing || t;
    ELSIF NOT EXISTS (SELECT 1 FROM pg_index WHERE indrelid = ('public.' || t)::regclass AND indisprimary) THEN
      nopk := nopk || t;
    END IF;
  END LOOP;
  IF cardinality(missing) > 0 OR cardinality(nopk) > 0 THEN
    RAISE EXCEPTION 'Kratos 表与预期不符：缺失 %，无主键 %', missing, nopk;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'switchyard_accounts') THEN
    RAISE EXCEPTION '发布 switchyard_accounts 已存在';
  END IF;
  EXECUTE 'CREATE PUBLICATION switchyard_accounts FOR TABLE ' ||
    (SELECT string_agg('public.' || quote_ident(x), ', ') FROM unnest(wanted) x) ||
    ' WITH (publish = ''insert, update, delete'')';
END $$;
GRANT SELECT ON identities, identity_credentials, identity_credential_identifiers,
  identity_verifiable_addresses, identity_recovery_addresses TO switchyard_repl;
