package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/store"
)

// Select by primary key, avoiding OFFSET and COUNT. Joining only receipts for
// this notifier keeps a failed receiver independent of successful receivers.
func (s *Store) ListNotificationPage(ctx context.Context, q store.NotificationQuery) ([]model.Finding, error) {
	if q.Limit < 1 {
		return nil, fmt.Errorf("notification page limit must be positive")
	}
	predicate := ""
	var cutoff time.Time
	switch q.Status {
	case model.StatusOpen:
		predicate = findingAssetVisible + ` AND (d.finding_id IS NULL OR d.resolved_at IS NOT NULL OR
			d.severity <> f.severity OR d.reopened_count <> f.reopened_count OR d.delivered_at <= $4)`
		cutoff = q.RefreshBefore
	case model.StatusResolved:
		// An assertion we delivered can recover even across an extended outage.
		// Include recent untracked resolutions when upgrading from older senders.
		predicate = `(d.finding_id IS NOT NULL OR f.resolved_at >= $4)
			AND d.resolved_at IS DISTINCT FROM f.resolved_at`
		cutoff = q.ResolvedSince
	default:
		return nil, fmt.Errorf("invalid notification status %q", q.Status)
	}
	rows, err := s.pool.Query(ctx, `SELECT `+findingCols+findingFrom+`
		LEFT JOIN notification_deliveries d ON d.notifier = $1 AND d.finding_id = f.id
		WHERE f.status = $2 AND ($3::smallint = 0 OR f.severity_rank >= $3) AND `+predicate+`
		AND f.id > $5 ORDER BY f.id LIMIT $6`, q.Notifier, q.Status, q.Floor.Rank(), cutoff, q.AfterID, q.Limit)
	if err != nil {
		return nil, err
	}
	return collectFindings(rows)
}

func (s *Store) RecordNotifications(ctx context.Context, notifier string, findings []model.Finding, at time.Time) error {
	ids := make([]int64, len(findings))
	severities := make([]string, len(findings))
	reopened := make([]int, len(findings))
	resolved := make([]*time.Time, len(findings))
	for i, f := range findings {
		ids[i], severities[i] = f.ID, string(f.Severity)
		reopened[i], resolved[i] = f.ReopenedCount, f.ResolvedAt
	}
	// Store only the lightweight version we sent. A concurrent scan can change
	// the finding while HTTP is in flight; its new version is due on the next poll.
	// A finding that resolves between the two reads can occur in both batches:
	// keep its last (resolved) delivery.
	_, err := s.pool.Exec(ctx, `INSERT INTO notification_deliveries AS d
		(notifier, finding_id, severity, reopened_count, resolved_at, delivered_at)
		SELECT DISTINCT ON (id) $1, id, sev, reopened, resolved, $2
		FROM unnest($3::bigint[], $4::text[], $5::integer[], $6::timestamptz[])
			WITH ORDINALITY AS batch(id, sev, reopened, resolved, ord)
		ORDER BY id, ord DESC
		ON CONFLICT (notifier, finding_id) DO UPDATE SET severity=excluded.severity,
			reopened_count=excluded.reopened_count, resolved_at=excluded.resolved_at, delivered_at=excluded.delivered_at
		WHERE d.delivered_at <= excluded.delivered_at`, notifier, at, ids, severities, reopened, resolved)
	return err
}
