BEGIN;

CREATE TABLE switchyard_identity.authorization_tenants (
    tenant_id text PRIMARY KEY,
    authority_epoch text NOT NULL,
    generation bigint NOT NULL CHECK (generation >= 0),
    auth_revision bigint NOT NULL CHECK (auth_revision >= 0),
    snapshot jsonb NOT NULL,
    pending_operation text
);

CREATE TABLE switchyard_identity.authorization_operations (
    tenant_id text NOT NULL REFERENCES switchyard_identity.authorization_tenants(tenant_id),
    operation_id text NOT NULL,
    preparation_revision bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    plan jsonb NOT NULL,
    phase text NOT NULL CHECK (phase IN ('prepared', 'applied', 'complete')),
    PRIMARY KEY (tenant_id, operation_id)
);

COMMIT;
