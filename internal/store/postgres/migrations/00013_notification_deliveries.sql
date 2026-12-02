-- +goose Up
CREATE TABLE notification_deliveries (
    notifier text NOT NULL,
    finding_id bigint NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    severity text NOT NULL,
    reopened_count integer NOT NULL,
    resolved_at timestamptz,
    delivered_at timestamptz NOT NULL,
    PRIMARY KEY (notifier, finding_id)
);

-- +goose Down
DROP TABLE notification_deliveries;
