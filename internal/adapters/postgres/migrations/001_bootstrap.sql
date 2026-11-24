BEGIN;

CREATE SCHEMA switchyard_identity;

CREATE TABLE switchyard_identity.bootstrap (
    singleton boolean PRIMARY KEY CHECK (singleton),
    operation_id uuid NOT NULL,
    request_tag bytea,
    identity_id uuid,
    sealed boolean NOT NULL DEFAULT false,
    CHECK (
        (identity_id IS NULL AND request_tag IS NOT NULL AND octet_length(request_tag) = 32 AND NOT sealed)
        OR (identity_id IS NOT NULL AND request_tag IS NULL)
    )
);

COMMIT;
