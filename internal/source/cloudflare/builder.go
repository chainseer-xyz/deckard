package cloudflare

import (
	"sort"

	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/source"
)

type assetID struct {
	kind    model.AssetKind
	key     string
	feature string
}

// builder accumulates and de-duplicates assets and relations so the same
// hostname or IP seen in several records yields one merged asset.
type builder struct {
	src    string
	assets map[assetID]*model.AssetInput
	order  []assetID
	rels   map[model.RelationInput]bool
	rorder []model.RelationInput

	partial       []string
	feature       string
	unavailable   map[string]bool
	accountByZone map[string]string
}

// skip records a feature that could not be read, making the discovery partial.
func (b *builder) skip(feature, reason string) {
	b.partial = append(b.partial, reason)
	if b.unavailable == nil {
		b.unavailable = map[string]bool{}
	}
	b.unavailable[feature] = true
}

func newBuilder(src string) *builder {
	return &builder{src: src, assets: map[assetID]*model.AssetInput{}, rels: map[model.RelationInput]bool{}}
}

// asset returns the (created on first use) asset; a non-empty zone is kept.
func (b *builder) asset(kind model.AssetKind, key, zone string) *model.AssetInput {
	id := assetID{kind, key, b.feature}
	a, ok := b.assets[id]
	if !ok {
		a = &model.AssetInput{Kind: kind, Key: key, Source: b.src, Attrs: map[string]any{}}
		b.assets[id] = a
		b.order = append(b.order, id)
	}
	if a.Zone == "" && zone != "" {
		a.Zone = zone
	}
	return a
}

func (b *builder) host(name, zone string) *model.AssetInput {
	return b.asset(model.KindHostname, name, zone)
}

func (b *builder) cloudResource(key string, attrs map[string]any) {
	a := b.asset(model.KindCloudResource, key, "")
	for k, v := range attrs {
		a.Attrs[k] = v
	}
}

func (b *builder) rel(fk model.AssetKind, fkey string, tk model.AssetKind, tkey string, t model.RelationType) {
	r := model.RelationInput{FromKind: fk, FromKey: fkey, ToKind: tk, ToKey: tkey, Type: t}
	if !b.rels[r] {
		b.rels[r] = true
		b.rorder = append(b.rorder, r)
	}
}

func (b *builder) discovery() *source.Discovery {
	d := &source.Discovery{}
	combined := map[assetID]*model.AssetInput{}
	for _, id := range b.order {
		a := b.assets[id]
		key := assetID{kind: id.kind, key: id.key}
		out := combined[key]
		if out == nil {
			out = &model.AssetInput{Kind: a.Kind, Key: a.Key, Source: b.src, DiscoveryFacts: map[string]model.FeatureFact{}}
			combined[key] = out
		}
		feature := id.feature
		if feature == "" {
			feature = "legacy-unknown"
		}
		out.DiscoveryFacts[feature] = model.FeatureFact{Zone: a.Zone, Attrs: a.Attrs}
	}
	seen := map[assetID]bool{}
	for _, id := range b.order {
		key := assetID{kind: id.kind, key: id.key}
		if seen[key] {
			continue
		}
		seen[key] = true
		out := combined[key]
		out.Zone, out.Attrs = mergeFeatureFacts(out.Kind, out.DiscoveryFacts)
		d.Assets = append(d.Assets, *out)
	}
	d.Relations = append(d.Relations, b.rorder...)
	d.Partial, d.PartialReasons = len(b.partial) > 0, b.partial
	if d.Partial {
		d.PreserveAssets = b.preserveAsset
		d.PreserveRelations = b.preserveRelation
		d.ReconcileFeatures = b.reconcileAsset
	}
	return d
}

// addUniq appends v to the []string attr k if absent, keeping it sorted.
func addUniq(attrs map[string]any, k, v string) {
	cur, _ := attrs[k].([]string)
	for _, e := range cur {
		if e == v {
			return
		}
	}
	cur = append(cur, v)
	if k != "origin_ips" { // origin_ips keeps record order; origin_ip is its first element
		sort.Strings(cur)
	}
	attrs[k] = cur
}
