package postgres

import (
	"context"

	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/jackc/pgx/v5"
)

// Preserve unreadable feature edges in the same identity transaction as assets.
// Other observers and all fully covered feature edges reconcile normally.
func preserveFeatureRelations(ctx context.Context, tx pgx.Tx, reporter string, in []model.RelationInput, keep func(model.Asset, model.Asset, model.RelationType) bool) ([]model.RelationInput, error) {
	rows, err := tx.Query(ctx, `SELECT from_id,to_id,type FROM relation_reporters WHERE reporter=$1 ORDER BY from_id,to_id,type`, reporter)
	if err != nil {
		return nil, err
	}
	type edge struct {
		from, to int64
		kind     model.RelationType
	}
	var edges []edge
	ids := map[int64]bool{}
	for rows.Next() {
		var e edge
		if err := rows.Scan(&e.from, &e.to, &e.kind); err != nil {
			rows.Close()
			return nil, err
		}
		edges = append(edges, e)
		ids[e.from] = true
		ids[e.to] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(edges) == 0 {
		return in, nil
	}
	var keys []int64
	for id := range ids {
		keys = append(keys, id)
	}
	ar, err := tx.Query(ctx, `SELECT `+assetCols+` FROM assets a WHERE a.id=ANY($1::bigint[])`, keys)
	if err != nil {
		return nil, err
	}
	assets, err := collectAssets(ar)
	if err != nil {
		return nil, err
	}
	byID := map[int64]model.Asset{}
	for _, a := range assets {
		byID[a.ID] = a
	}
	out := append([]model.RelationInput(nil), in...)
	for _, e := range edges {
		from, to := byID[e.from], byID[e.to]
		if keep(from, to, e.kind) {
			out = append(out, model.RelationInput{FromKind: from.Kind, FromKey: from.Key, ToKind: to.Kind, ToKey: to.Key, Type: e.kind})
		}
	}
	return out, nil
}
