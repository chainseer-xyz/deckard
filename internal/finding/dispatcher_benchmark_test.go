package finding_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chainseer-xyz/deckard/internal/check"
	"github.com/chainseer-xyz/deckard/internal/config"
	"github.com/chainseer-xyz/deckard/internal/finding"
	"github.com/chainseer-xyz/deckard/internal/inventory/pgtest"
	"github.com/chainseer-xyz/deckard/internal/notify"
	"github.com/chainseer-xyz/deckard/internal/notify/alertmanager"
	"github.com/chainseer-xyz/deckard/internal/store"
	"github.com/chainseer-xyz/deckard/internal/store/postgres"
)

// Run with -run '^$' -bench '^BenchmarkDispatcherBacklog$' -benchtime=1x.
// Time the compiled test binary with /usr/bin/time (-v on Linux, -l on macOS)
// to measure peak resident memory separately from the compiler and PostgreSQL.
func BenchmarkDispatcherBacklog(b *testing.B) {
	for range b.N {
		dispatchBacklog(b)
	}
}

func dispatchBacklog(b *testing.B) {
	b.StopTimer()
	ctx := b.Context()
	s := pgtest.New(b).(*postgres.Store)
	const total, high = 149565, 13700
	_, err := s.Pool().Exec(ctx, `INSERT INTO assets (kind,key,scope,source,first_seen,last_seen)
		SELECT 'hostname','host-'||i||'.example','owned','static',now(),now() FROM generate_series(1,129) i`)
	if err != nil {
		b.Fatal(err)
	}
	_, err = s.Pool().Exec(ctx, `INSERT INTO findings
		(fingerprint,check_name,asset_id,severity,severity_rank,title,evidence,status,first_seen,last_seen)
		SELECT i::text,'test.backlog',1+mod(i,128),
			CASE WHEN i <= $2 THEN 'high' ELSE 'low' END, CASE WHEN i <= $2 THEN 3 ELSE 1 END,
			'Synthetic finding',jsonb_build_object('payload',repeat('x',380)),'open',now(),now()
		FROM generate_series(1,$1::int) i`, total, high)
	if err != nil {
		b.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, "ANALYZE"); err != nil {
		b.Fatal(err)
	}

	var mu sync.Mutex
	var opens, recoveries, maxBatch int
	var opened, recovered [high + 1]bool
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var alerts []struct {
			Labels      map[string]string
			Annotations map[string]string
			EndsAt      time.Time
		}
		if err := json.NewDecoder(r.Body).Decode(&alerts); err != nil {
			b.Error(err)
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		maxBatch = max(maxBatch, len(alerts))
		for _, alert := range alerts {
			id, err := strconv.Atoi(alert.Labels["fingerprint"])
			if err != nil || id <= 0 || id > high || alert.Labels["severity"] != "high" {
				b.Errorf("unexpected delivery: %v", alert.Labels)
				continue
			}
			if alert.EndsAt.After(time.Now()) {
				if opened[id] || alert.Annotations["owner"] == "" {
					b.Errorf("repeated or unenriched open finding %d", id)
				}
				opened[id] = true
				opens++
			} else {
				if recovered[id] {
					b.Errorf("repeated recovery for %d", id)
				}
				recovered[id] = true
				recoveries++
			}
		}
	}))
	defer receiver.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n, err := alertmanager.New(config.AlertmanagerConfig{URLs: []string{receiver.URL}, MinSeverity: "high", Resend: 8 * time.Minute}, nil, log)
	if err != nil {
		b.Fatal(err)
	}
	d := finding.NewDispatcher(s, []notify.Notifier{n}, 8*time.Minute, log)
	p := finding.NewProcessor(s, finding.ProcessorConfig{ResolveAfter: 2}, log)
	asset, err := s.GetAsset(ctx, 129)
	if err != nil {
		b.Fatal(err)
	}
	var scans atomic.Int64
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(40 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-tick.C:
				_, err := p.Process(ctx, *asset, "test.scan-progress", &check.Result{})
				if err == nil {
					err = s.RecordScan(ctx, store.ScanRun{AssetID: asset.ID, Check: "test.scan-progress", Tier: "passive", StartedAt: now})
				}
				if err != nil {
					b.Error(err)
					return
				}
				scans.Add(1)
			}
		}
	}()
	defer func() { close(stop); <-done }()
	flush := func(name string) {
		b.Helper()
		started := time.Now()
		if err := d.Flush(ctx); err != nil {
			b.Fatal(err)
		}
		b.ReportMetric(time.Since(started).Seconds(), name+"-s")
	}
	b.StartTimer()
	flush("open")
	scanCount := scans.Load()
	if scanCount == 0 {
		b.Fatal("no scan completed during initial dispatch")
	}
	b.ReportMetric(float64(scanCount), "scans-during-open")
	_, err = s.Pool().Exec(ctx, `UPDATE findings SET status='resolved', resolved_at=clock_timestamp()
		WHERE check_name='test.backlog' AND severity='high'`)
	if err != nil {
		b.Fatal(err)
	}
	flush("recovery")
	flush("unchanged")
	b.StopTimer()
	mu.Lock()
	defer mu.Unlock()
	if opens != high || recoveries != high || maxBatch > 100 {
		b.Fatalf("open=%d recovered=%d max batch=%d; want %d distinct opens and recoveries in batches up to 100", opens, recoveries, maxBatch, high)
	}
	b.ReportMetric(float64(maxBatch), "max-alerts/request")
}
