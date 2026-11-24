BEGIN;

ALTER TABLE switchyard_identity.local_accounts
    ADD COLUMN pending_password_flow uuid,
    ADD COLUMN pending_password_session uuid,
    ADD COLUMN completed_password_flow uuid,
    ADD COLUMN completed_password_session uuid,
    ADD CHECK ((pending_password_flow IS NULL) = (pending_password_session IS NULL)),
    ADD CHECK ((completed_password_flow IS NULL) = (completed_password_session IS NULL)),
    ADD CHECK (NOT disabled OR pending_password_flow IS NULL);

COMMIT;
