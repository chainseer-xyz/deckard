-- +goose Up
CREATE TABLE finding_resource_deletions (
 finding_id bigint PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
 observed_through timestamptz NOT NULL,
 actor text NOT NULL,
 note text NOT NULL,
 proof jsonb NOT NULL
);

-- +goose Down
DROP TABLE finding_resource_deletions;
