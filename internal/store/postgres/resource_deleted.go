package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/store"
	"github.com/jackc/pgx/v5"
)

// ResolveDeletedResource serializes verification and resolution with inventory
// and ingest. The dry run verifies everything without changing persisted state.
func (s *Store) ResolveDeletedResource(ctx context.Context, id int64, in store.ResourceDeletion, now time.Time) (model.Finding, map[string]any, error) {
	var out model.Finding
	var proof map[string]any
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		if err := lockInventoryIdentity(ctx, tx); err != nil {
			return err
		}
		f, err := getFinding(ctx, tx, id)
		if err != nil {
			return notFound(err)
		}
		if f.Check != "ext.kubescape" || f.Source != "ingest:kubescape" || f.Status == model.StatusResolved || f.Fingerprint != in.Fingerprint || !f.LastSeen.Equal(in.LastSeen) || in.Verify == nil || in.Note == "" || in.Actor == "" {
			return store.ErrResourceDeletionConflict
		}
		proof, err = in.Verify(ctx, f)
		if err != nil {
			return fmt.Errorf("%w: %w", store.ErrResourceDeletionConflict, err)
		}
		out = f
		if in.DryRun {
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO finding_resource_deletions (finding_id,observed_through,actor,note,proof) VALUES ($1,GREATEST($2,COALESCE((SELECT observed_at FROM ingest_scopes WHERE tool='kubescape' AND scope=$6),$2)),$3,$4,$5)
    ON CONFLICT (finding_id) DO UPDATE SET observed_through=EXCLUDED.observed_through,actor=EXCLUDED.actor,note=EXCLUDED.note,proof=EXCLUDED.proof`, id, now, in.Actor, in.Note, proof, f.IngestScope); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE findings SET status='resolved',resolved_at=$2,status_actor=$3,suppression_note=$4,suppressed_until=NULL WHERE id=$1`, id, now, in.Actor, in.Note); err != nil {
			return err
		}
		out, err = getFinding(ctx, tx, id)
		if err != nil {
			return err
		}
		data := findingEventData(out)
		data["reason"] = "resource_deleted"
		data["actor"] = in.Actor
		data["note"] = in.Note
		data["proof"] = proof
		return addEvent(ctx, tx, "finding_resolved", out.AssetKey, data, now)
	})
	return out, proof, err
}
