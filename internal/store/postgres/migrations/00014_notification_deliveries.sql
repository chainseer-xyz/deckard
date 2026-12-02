-- +goose Up
CREATE TABLE notification_deliveries (
    notifier text NOT NULL,
    finding_id bigint NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    labels jsonb NOT NULL,
    active boolean NOT NULL,
    reopened_count integer NOT NULL,
    resolved_at timestamptz,
    delivered_at timestamptz NOT NULL,
    PRIMARY KEY (notifier, finding_id)
);

CREATE INDEX notification_deliveries_active_idx ON notification_deliveries (notifier, finding_id) WHERE active;

-- +goose Down
DROP TABLE notification_deliveries;
