package postgres

import (
	"context"
	"math"
	"time"

	"github.com/chainseer-xyz/deckard/internal/store"
)

// ListEventsAfter pages event streams by ascending ID, independently of the
// newest-first ListEvents query used for the recent changes view.
func (s *Store) ListEventsAfter(ctx context.Context, since time.Time, afterID int64, limit int) ([]store.Event, error) {
	if since.IsZero() {
		since = time.Unix(0, 0)
	}
	query := `SELECT id, type, subject, data, at FROM events WHERE at >= $1 AND id > $2 ORDER BY id ASC`
	args := []any{since, afterID}
	if limit > 0 {
		query += ` LIMIT $3`
		args = append(args, limit)
	}
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []store.Event
	for rows.Next() {
		var event store.Event
		var data map[string]any
		if err := rows.Scan(&event.ID, &event.Type, &event.Subject, &data, &event.At); err != nil {
			return nil, err
		}
		event.Data = nilIfEmpty(data)
		events = append(events, event)
	}
	return events, rows.Err()
}

// PatrolChanges takes the event-time classification from the journal. A retired
// asset can still be opened by its exact (kind, key) identity. The bounded page
// joins to assets only for its detail links, never to infer historical scope.
func (s *Store) PatrolChanges(ctx context.Context, q store.PatrolQuery) (store.PatrolPage, error) {
	before, beforeID := q.Before, q.BeforeID
	if before.IsZero() {
		before, beforeID = q.Until, math.MaxInt64
	}
	const query = `
		WITH counts AS (
			SELECT type, count(*) AS n FROM events
			WHERE at BETWEEN $1 AND $2 GROUP BY type
		), page AS (
			SELECT id, type, subject, data, at FROM events
			WHERE at BETWEEN $1 AND $2 AND (at, id) < ($3, $4)
			  AND type IN ('asset_added','asset_changed','asset_removed','asset_revived')
			  AND (data->>'scope' = 'owned' OR
			       (type = 'asset_changed' AND data->>'previous_scope' = 'owned'))
			  AND data->>'kind' IN ('zone','hostname','ip','service','url')
			ORDER BY at DESC, id DESC LIMIT $5
		), linked AS (
			SELECT p.id, p.type, p.subject, p.at,
			       p.data || jsonb_strip_nulls(jsonb_build_object('asset_id', a.id)) AS data
			FROM page p LEFT JOIN assets a ON a.kind = p.data->>'kind' AND a.key = p.subject
		)
		SELECT COALESCE((SELECT jsonb_object_agg(type, n) FROM counts), '{}'),
		       COALESCE((SELECT jsonb_agg(to_jsonb(l) ORDER BY l.at DESC, l.id DESC) FROM linked l), '[]')`
	var page store.PatrolPage
	err := s.pool.QueryRow(ctx, query, q.Since, q.Until, before, beforeID, q.Limit).Scan(&page.Counts, &page.Items)
	return page, err
}
