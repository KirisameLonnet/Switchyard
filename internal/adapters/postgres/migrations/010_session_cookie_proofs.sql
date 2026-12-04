BEGIN;

ALTER TABLE switchyard_identity.local_session_admissions
    ADD COLUMN cookie_proof bytea,
    ADD COLUMN cookie_authority_scope uuid,
    ADD CONSTRAINT local_session_admissions_cookie_proof_check CHECK (
        (cookie_proof IS NULL AND cookie_authority_scope IS NULL)
        OR (cookie_proof IS NOT NULL AND octet_length(cookie_proof) = 32 AND cookie_authority_scope IS NOT NULL)
    );

CREATE UNIQUE INDEX local_session_admissions_cookie_proof
    ON switchyard_identity.local_session_admissions (cookie_authority_scope, cookie_proof)
    WHERE cookie_proof IS NOT NULL;

COMMIT;
