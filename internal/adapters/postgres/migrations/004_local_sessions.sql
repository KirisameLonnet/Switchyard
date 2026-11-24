BEGIN;

CREATE TABLE switchyard_identity.session_realm (
    singleton boolean PRIMARY KEY CHECK (singleton),
    namespace text NOT NULL CHECK (octet_length(namespace) BETWEEN 1 AND 256)
);

CREATE TABLE switchyard_identity.local_accounts (
    identity_id uuid PRIMARY KEY,
    username text UNIQUE CHECK (username ~ '^[a-z0-9._-]{3,64}$'),
    credential_version bigint NOT NULL DEFAULT 1 CHECK (credential_version > 0),
    disabled boolean NOT NULL DEFAULT false,
    CHECK (disabled OR username IS NOT NULL)
);

CREATE TABLE switchyard_identity.local_session_admissions (
    session_id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES switchyard_identity.local_accounts(identity_id),
    credential_version bigint NOT NULL CHECK (credential_version > 0),
    expires_at timestamptz NOT NULL,
    revoked boolean NOT NULL DEFAULT false
);
CREATE INDEX local_session_admissions_expiry ON switchyard_identity.local_session_admissions (identity_id, expires_at);

COMMIT;
