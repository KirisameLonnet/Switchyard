BEGIN;

ALTER TABLE switchyard_identity.local_accounts
    ADD COLUMN pending_password_scope uuid,
    ADD CHECK (pending_password_scope IS NULL OR (pending_password_flow IS NOT NULL AND pending_password_reset IS NULL));

ALTER TABLE switchyard_identity.local_password_resets
    ADD COLUMN retired_operation_id uuid,
    ADD COLUMN retired_authority_scope uuid,
    ADD CHECK ((retired_operation_id IS NULL) = (retired_authority_scope IS NULL)),
    ADD CHECK (retired_operation_id IS DISTINCT FROM operation_id AND retired_authority_scope IS DISTINCT FROM authority_scope);

COMMIT;
