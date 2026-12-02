BEGIN;

CREATE TABLE switchyard_identity.local_account_creation_operations (
    operation_id uuid PRIMARY KEY,
    username text NOT NULL CHECK (username ~ '^[a-z0-9._-]{3,64}$'),
    request_proof bytea NOT NULL CHECK (octet_length(request_proof) = 32)
);

CREATE TABLE switchyard_identity.local_account_access_operations (
    operation_id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES switchyard_identity.local_accounts(identity_id),
    enabled boolean NOT NULL,
    previous_credential_version bigint NOT NULL CHECK (previous_credential_version > 0),
    credential_version bigint NOT NULL CHECK (credential_version >= previous_credential_version)
);

COMMIT;
