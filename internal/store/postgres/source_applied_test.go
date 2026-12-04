package postgres_test

import (
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/chainseer-xyz/deckard/internal/store/postgres"
)

func TestSourceAppliedMigration(t *testing.T) {
	ctx := t.Context()
	s, err := postgres.New(ctx, freshDB(t, false), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	db := stdlib.OpenDBFromPool(s.Pool())
	t.Cleanup(func() { _ = db.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, db, os.DirFS("migrations"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 16); err != nil {
		t.Fatal(err)
	}
	ok := time.Unix(1700000000, 0).UTC()
	attempt := ok.Add(time.Hour)
	_, err = s.Pool().Exec(ctx, `INSERT INTO syncs (source, last_run, last_ok, error, duration_ms)
		VALUES ('a', $2, $1, 'suspicious shrink: test', 500), ('b', $2, $1, 'unavailable', 500),
		       ('c', $2, NULL, 'unavailable', 500)`, ok, attempt)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListSyncs(ctx)
	if err != nil || len(rows) != 3 {
		t.Fatalf("migrated rows=%+v err=%v", rows, err)
	}
	if !rows[0].ShrinkGuardActive || !rows[0].LastApplied.Equal(attempt.Add(500*time.Millisecond)) || !rows[0].LastOK.Equal(ok) {
		t.Fatalf("legacy guarded snapshot: %+v", rows[0])
	}
	if rows[1].ShrinkGuardActive || !rows[1].LastApplied.Equal(ok) || !rows[2].LastApplied.IsZero() {
		t.Fatalf("legacy failures: %+v", rows[1:])
	}
	// A previous-version writer can still complete a sync during rollout.
	complete := attempt.Add(time.Hour)
	if _, err := s.Pool().Exec(ctx, `UPDATE syncs SET last_run=$1, last_ok=$1, error='' WHERE source='a'`, complete); err != nil {
		t.Fatal(err)
	}
	rows, err = s.ListSyncs(ctx)
	if err != nil || rows[0].ShrinkGuardActive || !rows[0].LastApplied.Equal(complete) {
		t.Fatalf("rolling upgrade rows=%+v err=%v", rows, err)
	}
}
