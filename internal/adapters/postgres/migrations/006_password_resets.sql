BEGIN;

CREATE TABLE switchyard_identity.local_password_resets (
    operation_id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES switchyard_identity.local_accounts(identity_id),
    authority_scope uuid NOT NULL,
    credential_version bigint NOT NULL CHECK (credential_version > 0),
    request_proof bytea NOT NULL CHECK (octet_length(request_proof) = 32),
    phase text NOT NULL CHECK (phase IN ('reserved', 'applying', 'applied', 'rejected', 'complete', 'failed', 'cancelled')),
    session_ciphertext bytea,
    CHECK ((phase IN ('applying', 'applied', 'rejected')) = (session_ciphertext IS NOT NULL)),
    CHECK (session_ciphertext IS NULL OR octet_length(session_ciphertext) BETWEEN 28 AND 4096),
    UNIQUE (identity_id, operation_id)
);

ALTER TABLE switchyard_identity.local_accounts
    ADD COLUMN pending_password_reset uuid,
    ADD FOREIGN KEY (identity_id, pending_password_reset)
        REFERENCES switchyard_identity.local_password_resets(identity_id, operation_id),
    -- Earlier replicas also reject this account through the existing password gate.
    ADD CHECK (pending_password_reset IS NULL OR (
        NOT disabled AND pending_password_flow IS NOT DISTINCT FROM pending_password_reset
        AND pending_password_session IS NOT DISTINCT FROM pending_password_reset
    ));

COMMIT;
