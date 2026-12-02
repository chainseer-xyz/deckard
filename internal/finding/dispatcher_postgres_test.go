package finding_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/chainseer-xyz/deckard/internal/config"
	"github.com/chainseer-xyz/deckard/internal/finding"
	"github.com/chainseer-xyz/deckard/internal/inventory/pgtest"
	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/notify"
	"github.com/chainseer-xyz/deckard/internal/notify/alertmanager"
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
	if n.resolved != highFindings+1 {
		t.Fatalf("delivered %d closed series, want %d including the old severity", n.resolved, highFindings+1)
	}
}

func TestDispatcherClosesPreviousAlertmanagerLabels(t *testing.T) {
	ctx := context.Background()
	st := pgtest.New(t)
	pool := st.(interface{ Pool() *pgxpool.Pool }).Pool()
	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	const refresh = 30 * time.Minute
	type alert struct {
		Labels map[string]string
		EndsAt time.Time
	}
	var received []alert
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v2/alerts" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		var batch []alert
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, batch...)
		mu.Unlock()
	}))
	defer server.Close()
	newDispatcher := func(excluded ...string) *finding.Dispatcher {
		t.Helper()
		n, err := alertmanager.New(config.AlertmanagerConfig{
			URLs: []string{server.URL}, MinSeverity: "high", Resend: refresh, ExcludeChecks: excluded,
		}, nil, nil, alertmanager.WithClock(clock))
		if err != nil {
			t.Fatal(err)
		}
		return finding.NewDispatcher(st, []notify.Notifier{n}, refresh, nil, finding.WithEnricher(nil), finding.WithClock(clock))
	}
	d := newDispatcher()
	poll := func(count int) []alert {
		t.Helper()
		now = now.Add(time.Minute)
		if err := d.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		batch := received
		received = nil
		if len(batch) != count {
			t.Fatalf("got %d alerts, want %d: %+v", len(batch), count, batch)
		}
		return batch
	}
	closed := func(prev, msg alert) {
		t.Helper()
		if !maps.Equal(prev.Labels, msg.Labels) || !msg.EndsAt.Equal(now) {
			t.Fatalf("expected original labels %+v expiring at %s; got %+v", prev.Labels, now, msg)
		}
	}
	diff, err := st.AddDiscovered(ctx, []store.AssetUpsert{{
		AssetInput: model.AssetInput{Kind: model.KindHostname, Key: "service.example", Source: "inventory", Zone: "example"},
		Scope:      model.ScopeOwned,
	}}, nil, now)
	if err != nil || len(diff.Added) != 1 {
		t.Fatalf("create asset: added=%d err=%v", len(diff.Added), err)
	}
	var id int64
	err = pool.QueryRow(ctx, `INSERT INTO findings (fingerprint,check_name,asset_id,severity,severity_rank,title,status,first_seen,last_seen)
		VALUES ('example-fingerprint','example.check',$1,'high',3,'example','open',$2,$2) RETURNING id`, diff.Added[0].ID, now).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	initial := poll(1)[0]
	if initial.Labels["source"] != "inventory" || !initial.EndsAt.Equal(now.Add(2*refresh)) {
		t.Fatalf("unexpected initial assertion: %+v", initial)
	}
	poll(0)
	if _, err := pool.Exec(ctx, `UPDATE findings SET source='collector', tags='{KEV}', severity='critical', severity_rank=4 WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	changed := poll(2)
	closed(initial, changed[0])
	if changed[1].Labels["severity"] != "critical" || changed[1].Labels["source"] != "collector" || changed[1].Labels["kev"] != "true" || !changed[1].EndsAt.After(now) {
		t.Fatalf("unexpected replacement assertion: %+v", changed[1])
	}

	if _, err := pool.Exec(ctx, `UPDATE findings SET severity='medium', severity_rank=2 WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	closed(changed[1], poll(1)[0])
	poll(0)
	if _, err := pool.Exec(ctx, `UPDATE findings SET severity='high', severity_rank=3 WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	raised := poll(1)[0]

	// Restart with an exclusion. Only the previously asserted series needs a
	// withdrawal. Excluded rows must never acquire a delivery receipt in SQL.
	d = newDispatcher("example.check", "example.quiet")
	if _, err := pool.Exec(ctx, `INSERT INTO findings
		(fingerprint, check_name, asset_id, severity, severity_rank, title, status, first_seen, last_seen, resolved_at)
		VALUES ('quiet-open','example.quiet',$1,'high',3,'open','open',$2,$2,NULL),
		       ('quiet-resolved','example.quiet',$1,'high',3,'recovered','resolved',$2,$2,$2)`, diff.Added[0].ID, now); err != nil {
		t.Fatal(err)
	}
	closed(raised, poll(1)[0])
	poll(0)
	var receipts int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries d
		JOIN findings f ON f.id=d.finding_id WHERE f.check_name='example.quiet'`).Scan(&receipts); err != nil || receipts != 0 {
		t.Fatalf("excluded findings acquired %d delivery receipts: %v", receipts, err)
	}

	d = newDispatcher("example.quiet")
	restored := poll(1)[0]
	if !maps.Equal(raised.Labels, restored.Labels) || !restored.EndsAt.Equal(now.Add(2*refresh)) {
		t.Fatalf("removing the exclusion did not restore the open alert: %+v", restored)
	}
	if err := st.ChangeFindingStatus(ctx, id, store.StatusChange{Status: model.StatusAcknowledged, Actor: "operator"}, now); err != nil {
		t.Fatal(err)
	}
	closed(restored, poll(1)[0])
	poll(0)
}
