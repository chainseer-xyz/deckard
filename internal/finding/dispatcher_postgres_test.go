package finding_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chainseer-xyz/deckard/internal/finding"
	"github.com/chainseer-xyz/deckard/internal/inventory/pgtest"
	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/notify"
	"github.com/chainseer-xyz/deckard/internal/store"
)

type pageObservedStore struct {
	store.Store
	mu            sync.Mutex
	queries       int
	maxRows       int
	floor         model.Severity
	pendingRows   int
	pageDelivered bool
	readAhead     bool
}

func (s *pageObservedStore) ListNotificationPage(ctx context.Context, q store.NotificationQuery) ([]model.Finding, error) {
	if q.Status != model.StatusOpen {
		return s.Store.ListNotificationPage(ctx, q)
	}
	s.mu.Lock()
	if s.pendingRows > 0 && !s.pageDelivered {
		s.readAhead = true
	}
	s.mu.Unlock()
	rows, err := s.Store.ListNotificationPage(ctx, q)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries++
	s.floor = q.Floor
	s.pendingRows = len(rows)
	s.pageDelivered = len(rows) == 0
	if len(rows) > s.maxRows {
		s.maxRows = len(rows)
	}
	return rows, err
}

func (s *pageObservedStore) delivered(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n != s.pendingRows {
		s.readAhead = true
	}
	s.pageDelivered = true
}

type boundedPageNotifier struct {
	store    *pageObservedStore
	floor    model.Severity
	total    int
	resolved int
	maxOpen  int
}

func (n *boundedPageNotifier) Name() string { return "bounded-test" }
func (n *boundedPageNotifier) SeverityFloor() model.Severity {
	if n.floor == "" {
		return model.SeverityHigh
	}
	return n.floor
}
func (n *boundedPageNotifier) Notify(_ context.Context, open, resolved []model.Finding) error {
	if len(open) > 100 || len(resolved) > 100 {
		return fmt.Errorf("notifier received open=%d resolved=%d; page bound is 100", len(open), len(resolved))
	}
	if len(open) > n.maxOpen {
		n.maxOpen = len(open)
	}
	n.total += len(open)
	n.resolved += len(resolved)
	n.store.delivered(len(open))
	return nil
}

var _ notify.Notifier = (*boundedPageNotifier)(nil)

func TestDispatcherKeepsUnknownSeverityAtInfoFloor(t *testing.T) {
	ctx := context.Background()
	st := pgtest.New(t)
	poolStore := st.(interface{ Pool() *pgxpool.Pool })
	now := time.Now().UTC()
	diff, err := st.AddDiscovered(ctx, []store.AssetUpsert{{
		AssetInput: model.AssetInput{Kind: model.KindHostname, Key: "dispatcher-unknown.example", Source: "static", Zone: "example"},
		Scope:      model.ScopeOwned,
	}}, nil, now)
	if err != nil || len(diff.Added) != 1 {
		t.Fatalf("create asset: added=%d err=%v", len(diff.Added), err)
	}
	_, err = poolStore.Pool().Exec(ctx, `INSERT INTO findings
		(fingerprint,check_name,asset_id,severity,severity_rank,title,status,first_seen,last_seen,resolved_at)
		VALUES ('dispatcher-unknown-open','test.dispatcher',$1,'future',-1,'unknown open','open',$2,$2,NULL),
		('dispatcher-unknown-resolved','test.dispatcher',$1,'future',-1,'unknown resolved','resolved',$2,$2,$3)`, diff.Added[0].ID, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	tracked := &pageObservedStore{Store: st}
	n := &boundedPageNotifier{store: tracked, floor: model.SeverityInfo}
	d := finding.NewDispatcher(tracked, []notify.Notifier{n}, time.Minute,
		slog.New(slog.NewTextHandler(io.Discard, nil)), finding.WithEnricher(nil))
	if err := d.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if n.total != 1 || n.resolved != 1 {
		t.Fatalf("info-floor unknown severity was dropped: open=%d resolved=%d", n.total, n.resolved)
	}
}

func TestDispatcherStreamsLargePostgresFindingSetWithinPageBound(t *testing.T) {
	ctx := context.Background()
	st := pgtest.New(t)
	poolStore, ok := st.(interface{ Pool() *pgxpool.Pool })
	if !ok {
		t.Fatal("test store does not expose its PostgreSQL pool")
	}
	now := time.Now().UTC()
	diff, err := st.AddDiscovered(ctx, []store.AssetUpsert{{
		AssetInput: model.AssetInput{Kind: model.KindHostname, Key: "dispatcher-load.example", Source: "static", Zone: "example"},
		Scope:      model.ScopeOwned,
	}}, nil, now)
	if err != nil || len(diff.Added) != 1 {
		t.Fatalf("create asset: added=%d err=%v", len(diff.Added), err)
	}
	const totalFindings = 149565
	const highFindings = 13700
	_, err = poolStore.Pool().Exec(ctx, `INSERT INTO findings
		(fingerprint,check_name,asset_id,severity,severity_rank,title,evidence,status,first_seen,last_seen)
		SELECT 'dispatcher-load-' || g, 'test.dispatcher', $1,
			CASE WHEN g > $2 THEN 'high' ELSE 'low' END,
			CASE WHEN g > $2 THEN 3 ELSE 1 END,
			'Finding ' || g, jsonb_build_object('payload', repeat('x', 380)), 'open', $3, $3
		FROM generate_series(1,$4) AS g`, diff.Added[0].ID, totalFindings-highFindings, now, totalFindings)
	if err != nil {
		t.Fatal(err)
	}

	tracked := &pageObservedStore{Store: st}
	n := &boundedPageNotifier{store: tracked}
	d := finding.NewDispatcher(tracked, []notify.Notifier{n}, time.Minute,
		slog.New(slog.NewTextHandler(io.Discard, nil)), finding.WithEnricher(nil))
	if err := d.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if n.total != highFindings {
		t.Fatalf("notified %d findings, want only %d at/above the DB severity floor", n.total, highFindings)
	}
	if n.maxOpen > 100 || tracked.maxRows > 100 {
		t.Fatalf("page bound exceeded: notifier=%d database=%d", n.maxOpen, tracked.maxRows)
	}
	if tracked.floor != model.SeverityHigh {
		t.Fatalf("severity floor was not pushed into PostgreSQL: %q", tracked.floor)
	}
	if tracked.readAhead {
		t.Fatal("dispatcher fetched the next page before delivering the current page")
	}
	if tracked.queries != highFindings/100+1 {
		t.Fatalf("queried %d pages, want %d including the terminal empty page", tracked.queries, highFindings/100+1)
	}

	// A routine scan refresh does not re-notify, but a severity change does.
	_, err = poolStore.Pool().Exec(ctx, `UPDATE findings SET last_seen = $1,
		severity = CASE WHEN fingerprint = 'dispatcher-load-149565' THEN 'critical' ELSE severity END,
		severity_rank = CASE WHEN fingerprint = 'dispatcher-load-149565' THEN 4 ELSE severity_rank END
		WHERE severity = 'high'`, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if n.total != highFindings+1 {
		t.Fatalf("severity change: got %d new assertions", n.total-highFindings)
	}

	// More than the old 10,000-entry memory tracker recover at once. Restart
	// after an outage: earlier assertions still receive one recovery each.
	resolvedAt := now.Add(2 * time.Minute)
	_, err = poolStore.Pool().Exec(ctx, `UPDATE findings SET status='resolved', resolved_at=$1 WHERE severity_rank >=3`, resolvedAt)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Hour)
	restarted := finding.NewDispatcher(tracked, []notify.Notifier{n}, time.Minute, nil, finding.WithEnricher(nil), finding.WithClock(func() time.Time { return later }))
	for range 2 {
		if err := restarted.Flush(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n.resolved != highFindings {
		t.Fatalf("delivered %d recoveries, want %d", n.resolved, highFindings)
	}

}
