BEGIN;

CREATE SCHEMA switchyard_audit;

CREATE TABLE switchyard_audit.events (
    tenant_id text NOT NULL,
    event_id text NOT NULL,
    resource_id text NOT NULL,
    event_data bytea NOT NULL,
    PRIMARY KEY (tenant_id, event_id)
);

CREATE INDEX events_resource ON switchyard_audit.events (tenant_id, resource_id);

COMMIT;
