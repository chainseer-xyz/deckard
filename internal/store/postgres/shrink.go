package postgres

import (
	"context"

	"github.com/chainseer-xyz/deckard/internal/model"
)

// The guard includes legacy canonical source claims as well as reporter
// membership, matching ListAssets(Source). $2 and $3 carry paired identities.
const snapshotComparison = `
	FROM assets a
	LEFT JOIN (
		SELECT DISTINCT kind, key
		FROM unnest($2::text[], $3::text[]) AS observed(kind, key)
	) seen ON seen.kind = a.kind AND seen.key = a.key
	WHERE a.removed_at IS NULL AND (a.source = $1 OR $1 = ANY(a.reporters))
	  AND a.kind NOT IN ('package', 'container_image')`

func (s *Store) CountSnapshotMissing(ctx context.Context, source string, observed []model.AssetInput, preserve func(model.Asset) bool) (int, int, error) {
	kinds := make([]string, len(observed))
	keys := make([]string, len(observed))
	for i, asset := range observed {
		kinds[i], keys[i] = string(asset.Kind), asset.Key
	}

	var missing, eligible int
	if preserve == nil {
		err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE seen.key IS NULL), count(*)`+snapshotComparison,
			source, kinds, keys).Scan(&missing, &eligible)
		return missing, eligible, err
	}

	// Feature-specific guards inspect attributed facts. Only this path reads
	// metadata, and it retains a single database row at a time.
	rows, err := s.pool.Query(ctx, `SELECT `+assetCols+`, seen.key IS NULL`+snapshotComparison, source, kinds, keys)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var asset model.Asset
		var absent bool
		if err := rows.Scan(append(assetScanTargets(&asset), &absent)...); err != nil {
			return 0, 0, err
		}
		normalizeAsset(&asset)
		if preserve(asset) {
			continue
		}
		eligible++
		if absent {
			missing++
		}
	}
	return missing, eligible, rows.Err()
}
