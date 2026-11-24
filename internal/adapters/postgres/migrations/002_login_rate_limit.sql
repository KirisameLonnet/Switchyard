BEGIN;

CREATE TABLE switchyard_identity.login_rate_state (
    singleton boolean PRIMARY KEY CHECK (singleton),
    window_start bigint NOT NULL,
    attempts integer NOT NULL CHECK (attempts BETWEEN 0 AND 128),
    key_tag bytea CHECK (key_tag IS NULL OR octet_length(key_tag) = 32)
);
INSERT INTO switchyard_identity.login_rate_state VALUES (true, 0, 0, NULL);

CREATE TABLE switchyard_identity.login_rate_buckets (
    scope smallint NOT NULL CHECK (scope IN (1, 2)),
    bucket bytea NOT NULL CHECK (octet_length(bucket) = 32),
    attempts integer NOT NULL CHECK (attempts BETWEEN 1 AND 24),
    PRIMARY KEY (scope, bucket)
);

COMMIT;
