package postgres_test

import (
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/store/postgres"
)

func TestCountSnapshotMissing(t *testing.T) {
	s := newMigratedStore(t).(*postgres.Store)
	ctx := t.Context()
	backlog := 12
	if os.Getenv("DECKARD_IDENTITY_LOAD") == "1" {
		backlog = 180000
	}
	_, err := s.Pool().Exec(ctx, `INSERT INTO assets (kind, key, source, reporters, first_seen, last_seen)
		SELECT 'workload', 'pod-' || n, 'cluster', '{cluster}', now(), now()
		FROM generate_series(1, $1::int) n`, backlog)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Pool().Exec(ctx, `INSERT INTO assets (kind, key, source, reporters, first_seen, last_seen, removed_at, attrs) VALUES
		('hostname','shared.example.test','other','{other,cluster}',now(),now(),NULL,'{}'),
		('workload','shared.example.test','cluster','{cluster}',now(),now(),NULL,'{}'),
		('hostname','legacy.example.test','cluster','{}',now(),now(),NULL,'{}'),
		('hostname','protected.example.test','cluster','{cluster}',now(),now(),NULL,'{"feature":"protected"}'),
		('hostname','removed.example.test','cluster','{cluster}',now(),now(),now(),'{}'),
		('hostname','foreign.example.test','other','{other}',now(),now(),NULL,'{}'),
		('container_image','sha256:fixture','cluster','{cluster}',now(),now(),NULL,'{}'),
		('package','pkg:fixture','cluster','{cluster}',now(),now(),NULL,'{}')`)
	if err != nil {
		t.Fatal(err)
	}
	seen := []model.AssetInput{
		{Kind: model.KindHostname, Key: "shared.example.test"},
		{Kind: model.KindHostname, Key: "shared.example.test"},
		{Kind: model.KindHostname, Key: "new.example.test"},
	}
	currentWorkloads := min(backlog, 2500)
	for i := 1; i <= currentWorkloads; i++ {
		seen = append(seen, model.AssetInput{Kind: model.KindWorkload, Key: "pod-" + strconv.Itoa(i)})
	}
	start := time.Now()
	missing, eligible, err := s.CountSnapshotMissing(ctx, "cluster", seen, nil)
	if err != nil || missing != backlog+3-currentWorkloads || eligible != backlog+4 {
		t.Fatalf("missing=%d eligible=%d err=%v", missing, eligible, err)
	}
	t.Logf("compared %d observations with %d eligible assets in %s", len(seen), eligible, time.Since(start))
	preserve := func(a model.Asset) bool { return a.Attrs["feature"] == "protected" }
	missing, eligible, err = s.CountSnapshotMissing(ctx, "cluster", nil, preserve)
	if err != nil || missing != backlog+3 || eligible != backlog+3 {
		t.Fatalf("protected comparison missing=%d eligible=%d err=%v", missing, eligible, err)
	}
}
