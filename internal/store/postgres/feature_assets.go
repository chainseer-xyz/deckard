package postgres

import (
	"context"

	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/store"
	"github.com/jackc/pgx/v5"
)

// Recompose each source fact from independently observed feature contributions.
// This runs under the identity lock, including facts absent from the new report.
func prepareFeatureAssets(ctx context.Context, tx pgx.Tx, source string, in []store.AssetUpsert, opts []store.SnapshotOptions) ([]store.AssetUpsert, map[int64]bool, error) {
	var reconcile func(model.Asset, *model.AssetInput, bool) (model.AssetInput, bool)
	allowRetractions := true
	for _, o := range opts {
		if o.AdditiveOnly {
			allowRetractions = false
		}
		if o.ReconcileFeatures != nil {
			reconcile = o.ReconcileFeatures
		}
	}
	if reconcile == nil {
		return in, nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT `+assetCols+` FROM assets a WHERE $1=ANY(a.reporters) AND a.removed_at IS NULL ORDER BY a.id`, source)
	if err != nil {
		return nil, nil, err
	}
	old, err := collectAssets(rows)
	if err != nil {
		return nil, nil, err
	}
	type key struct {
		kind  model.AssetKind
		value string
	}
	inputs := map[key]store.AssetUpsert{}
	for _, it := range in {
		inputs[key{it.Kind, it.Key}] = it
	}
	protected := map[int64]bool{}
	for _, a := range old {
		k := key{a.Kind, a.Key}
		it, observed := inputs[k]
		var current *model.AssetInput
		if observed {
			current = &it.AssetInput
		}
		merged, keep := reconcile(a, current, allowRetractions)
		if !keep {
			delete(inputs, k)
			continue
		}
		if !observed {
			it = store.AssetUpsert{Scope: a.Scope, PreserveLastSeen: true}
		}
		it.AssetInput = merged
		for _, o := range opts {
			if o.PreserveAssets != nil && o.PreserveAssets(a) {
				it.PreserveFindings = true
				protected[a.ID] = true
			}
		}
		inputs[k] = it
	}
	out := make([]store.AssetUpsert, 0, len(inputs))
	for _, it := range inputs {
		out = append(out, it)
	}
	return out, protected, nil
}

func normalizeFeatureFacts(in map[string]model.FeatureFact) (map[string]model.FeatureFact, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := map[string]model.FeatureFact{}
	for key, f := range in {
		attrs, err := normalizeAttrs(f.Attrs)
		if err != nil {
			return nil, err
		}
		out[key] = model.FeatureFact{Zone: f.Zone, Attrs: nilIfEmpty(attrs)}
	}
	return out, nil
}
