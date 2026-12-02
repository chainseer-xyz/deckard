package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/store"
)

// These are the exact source fields of Alertmanager labels (see store.NotificationIdentity).
// Status, annotations, recurring observations and enrichment do not change alert identity.
const notificationLabels = `jsonb_build_object('check', f.check_name, 'fingerprint', f.fingerprint,
	'severity', f.severity, 'asset', a.key, 'zone', a.zone, 'source', ` + findingSource + `,
	'kev', EXISTS (SELECT 1 FROM unnest(f.tags) t WHERE lower(t)='kev'))`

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
		// When labels change, first close the old series using its stored labels.
		predicate = findingAssetVisible + ` AND (d.finding_id IS NULL OR NOT d.active OR
			((d.reopened_count <> f.reopened_count OR d.delivered_at <= $4) AND d.labels = ` + notificationLabels + `))`

		cutoff = q.RefreshBefore
	case model.StatusResolved:
		// An assertion we delivered can recover even across an extended outage.
		// Include recent untracked resolutions when upgrading from older senders.
		predicate = `((d.finding_id IS NULL AND f.resolved_at >= $4) OR
			(NOT d.active AND d.resolved_at IS NOT NULL AND d.resolved_at <> f.resolved_at))`
		cutoff = q.ResolvedSince
	default:
		return nil, fmt.Errorf("invalid notification status %q", q.Status)
	}
	rows, err := s.pool.Query(ctx, `SELECT `+findingCols+findingFrom+`
		LEFT JOIN notification_deliveries d ON d.notifier = $1 AND d.finding_id = f.id
		WHERE f.status = $2 AND ($3::smallint = 0 OR f.severity_rank >= $3) AND `+predicate+`
		AND f.id > $5 AND f.check_name <> ALL(COALESCE($7::text[],'{}')) ORDER BY f.id LIMIT $6`, q.Notifier, q.Status, q.Floor.Rank(), cutoff, q.AfterID, q.Limit, q.ExcludedChecks)
	if err != nil {
		return nil, err
	}
	return collectFindings(rows)
}

// ListRetiredNotifications pages only previously asserted identities. Expired
// assets and operator ack/suppression withdraw the alert without changing its finding.
// A true recovery preserves its resolution timestamp and current description.
func (s *Store) ListRetiredNotifications(ctx context.Context, q store.NotificationQuery) ([]model.Finding, error) {
	if q.Limit < 1 {
		return nil, fmt.Errorf("notification page limit must be positive")
	}
	rows, err := s.pool.Query(ctx, `SELECT f.id, d.labels, f.title, f.description, f.remediation,
		f.first_seen, f.resolved_at, f.reopened_count FROM notification_deliveries d
		JOIN findings f ON f.id = d.finding_id JOIN assets a ON a.id = f.asset_id
		WHERE d.notifier = $1 AND d.active AND d.finding_id > $2 AND
			(f.status <> 'open' OR NOT `+findingAssetVisible+` OR ($3::smallint > 0 AND f.severity_rank < $3)
			OR f.check_name = ANY($4::text[]) OR d.labels <> `+notificationLabels+`)
		ORDER BY d.finding_id LIMIT $5`, q.Notifier, q.AfterID, q.Floor.Rank(), q.ExcludedChecks, q.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var fs []model.Finding
	for rows.Next() {
		var f model.Finding
		var labels store.NotificationIdentity
		if err := rows.Scan(&f.ID, &labels, &f.Title, &f.Description, &f.Remediation, &f.FirstSeen, &f.ResolvedAt, &f.ReopenedCount); err != nil {
			return nil, err
		}
		labels.Apply(&f)
		fs = append(fs, f)
	}
	return fs, rows.Err()
}

func (s *Store) RecordNotifications(ctx context.Context, notifier string, findings []model.Finding, at time.Time, active bool) error {
	type receipt struct {
		ID       int64                      `json:"id"`
		Labels   store.NotificationIdentity `json:"labels"`
		Reopened int                        `json:"reopened"`
		Resolved *time.Time                 `json:"resolved"`
	}
	batch := make([]receipt, len(findings))
	for i, f := range findings {
		batch[i] = receipt{f.ID, store.NotificationIdentityOf(f), f.ReopenedCount, f.ResolvedAt}
	}
	// Store the version actually sent: a concurrent change remains due.
	_, err := s.pool.Exec(ctx, `INSERT INTO notification_deliveries AS d
		(notifier, finding_id, labels, reopened_count, resolved_at, delivered_at, active)
		SELECT $1, id, labels, reopened, resolved, $2, $3 FROM jsonb_to_recordset($4::jsonb)
			AS batch(id bigint, labels jsonb, reopened integer, resolved timestamptz)
		ON CONFLICT (notifier, finding_id) DO UPDATE SET labels=excluded.labels, active=excluded.active,
			reopened_count=excluded.reopened_count, resolved_at=excluded.resolved_at, delivered_at=excluded.delivered_at
		WHERE d.delivered_at <= excluded.delivered_at`, notifier, at, active, batch)
	return err
}
