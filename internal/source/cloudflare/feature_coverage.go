package cloudflare

import (
	"sort"
	"strings"

	"github.com/chainseer-xyz/deckard/internal/model"
)

var featureOrder = []string{"zones", "dns", "load balancers", "spectrum apps", "load balancer pools", "tunnels", "legacy-unknown"}

func featureType(key string) string { kind, _, _ := strings.Cut(key, "|"); return kind }

func mergeFeatureFacts(kind model.AssetKind, facts map[string]model.FeatureFact) (string, map[string]any) {
	priorities := map[string]int{}
	for i, k := range featureOrder {
		priorities[k] = i
	}
	keys := make([]string, 0, len(facts))
	for k := range facts {
		keys = append(keys, k)
	}
	rank := func(k string) int {
		if n, ok := priorities[featureType(k)]; ok {
			return n
		}
		return len(featureOrder)
	}
	sort.Slice(keys, func(i, j int) bool {
		if rank(keys[i]) != rank(keys[j]) {
			return rank(keys[i]) < rank(keys[j])
		}
		return keys[i] < keys[j]
	})
	stringsOf := func(v any) []string {
		var out []string
		switch x := v.(type) {
		case []string:
			out = append(out, x...)
		case []any:
			for _, item := range x {
				if s, ok := item.(string); ok {
					out = append(out, s)
				}
			}
		}
		return out
	}
	zone := ""
	attrs := map[string]any{}
	for _, k := range keys {
		f := facts[k]
		if zone == "" {
			zone = f.Zone
		}
		for key, v := range f.Attrs {
			switch key {
			case "pools", "record_types", "content", "origin_ips":
				values := stringsOf(attrs[key])
				for _, value := range stringsOf(v) {
					found := false
					for _, old := range values {
						if old == value {
							found = true
						}
					}
					if !found {
						values = append(values, value)
					}
				}
				if key != "origin_ips" {
					sort.Strings(values)
				}
				attrs[key] = values
			case "origin_ip", "ttl":
				if _, exists := attrs[key]; !exists {
					attrs[key] = v
				}
			case "proxied":
				if previous, ok := attrs[key].(bool); ok {
					current, _ := v.(bool)
					if kind == model.KindIP {
						attrs[key] = previous && current
					} else {
						attrs[key] = previous || current
					}
				} else {
					attrs[key] = v
				}
			default:
				attrs[key] = v
			}
		}
	}
	if len(attrs) == 0 {
		attrs = nil
	}
	return zone, attrs
}

func (b *builder) unread(feature string) bool {
	kind := featureType(feature)
	switch kind {
	case "zones", "dns", "load balancers", "load balancer pools", "spectrum apps", "tunnels":
	default:
		return true
	}
	if strings.Contains(feature, "|") {
		return b.unavailable[feature]
	}
	// A legacy unpartitioned fragment cannot be attributed to a successful sibling.
	for failed := range b.unavailable {
		if featureType(failed) == kind {
			return true
		}
	}
	return false
}

func (b *builder) anyUnread(kind string) bool {
	for feature := range b.unavailable {
		if featureType(feature) == kind {
			return true
		}
	}
	return false
}

func (b *builder) assetFacts(a model.Asset) (map[string]model.FeatureFact, bool) {
	f, ok := a.SourceFacts[b.src]
	if !ok {
		if a.Source == b.src {
			f = model.SourceFact{Zone: a.Zone, Attrs: a.Attrs}
		} else {
			for _, r := range a.Reporters {
				if r == b.src {
					return map[string]model.FeatureFact{"legacy-unknown": {}}, true
				}
			}
			return nil, false
		}
	}
	if len(f.FeatureFacts) > 0 {
		return f.FeatureFacts, true
	}
	// Split the known pre-upgrade native fields, never copy a DNS value into
	// a denied pool fragment. Unrecognized fields retain their own unknown fact.
	out := map[string]model.FeatureFact{}
	used := map[string]bool{}
	add := func(feature, zone string, keys ...string) {
		attrs := map[string]any{}
		for _, k := range keys {
			if v, ok := f.Attrs[k]; ok {
				attrs[k] = v
				used[k] = true
			}
		}
		if len(attrs) == 0 {
			attrs = nil
		}
		out[feature] = model.FeatureFact{Zone: zone, Attrs: attrs}
	}
	all := func(feature string) { out[feature] = model.FeatureFact{Zone: f.Zone, Attrs: f.Attrs} }
	switch {
	case a.Kind == model.KindZone:
		all("zones")
		return out, true
	case a.Key == ProxyKey:
		all("dns")
		return out, true
	case f.Attrs["type"] == "tunnel" && strings.HasPrefix(a.Key, "cloudflare:tunnel:"):
		all("tunnels")
		return out, true
	}
	if f.Attrs["record_types"] != nil || f.Attrs["proxied"] != nil || f.Attrs["exposed"] != nil {
		zone := f.Zone
		keys := []string{"record_types", "ttl", "proxied", "wildcard", "content", "origin_ip", "origin_ips", "exposed"}
		if a.Kind == model.KindIP {
			zone = ""
			keys = append(keys, "origin")
		}
		add("dns", zone, keys...)
	}
	if f.Attrs["load_balancer"] == true {
		add("load balancers", f.Zone, "load_balancer", "lb_proxied")
	}
	if f.Attrs["pools"] != nil {
		add("load balancer pools", "", "origin", "pools", "pool_enabled")
	}
	if f.Attrs["spectrum"] == true {
		add("spectrum apps", f.Zone, "spectrum", "app_id", "edge_hostname")
	}
	if f.Attrs["origin"] == true && f.Attrs["pools"] == nil {
		add("spectrum apps", "", "origin")
	}
	// Only DNS CNAME targets have no native attributes. Other producers mark
	// load balancers, pool origins or Spectrum, including shared addresses.
	if a.Kind == model.KindHostname && len(f.Attrs) == 0 {
		out["dns"] = model.FeatureFact{Zone: f.Zone}
	}
	unknown := map[string]any{}
	for k, v := range f.Attrs {
		if !used[k] {
			unknown[k] = v
		}
	}
	if len(unknown) > 0 || len(out) == 0 {
		zone := ""
		if len(out) == 0 {
			zone = f.Zone
		}
		out["legacy-unknown"] = model.FeatureFact{Zone: zone, Attrs: unknown}
	}
	return out, true
}

func (b *builder) preserveAsset(a model.Asset) bool {
	facts, reported := b.assetFacts(a)
	if !reported {
		return false
	}
	for feature := range facts {
		if b.unread(feature) {
			return true
		}
	}
	return false
}

func (b *builder) reconcileAsset(old model.Asset, current *model.AssetInput, allowRetractions bool) (model.AssetInput, bool) {
	facts, _ := b.assetFacts(old)
	merged := map[string]model.FeatureFact{}
	for feature, f := range facts {
		if !allowRetractions || b.unread(feature) {
			merged[feature] = f
		}
	}
	out := model.AssetInput{Kind: old.Kind, Key: old.Key, Source: b.src}
	if current != nil {
		out = *current
		for feature, f := range current.DiscoveryFacts {
			merged[feature] = f
		}
	}
	if len(merged) == 0 {
		return out, false
	}
	out.DiscoveryFacts = merged
	out.Zone, out.Attrs = mergeFeatureFacts(out.Kind, merged)
	return out, true
}

func (b *builder) preserveRelation(from, to model.Asset, kind model.RelationType) bool {
	switch kind {
	case model.RelResolvesTo, model.RelCNAMETo, model.RelProxiedBy:
		return b.anyUnread("dns")
	case model.RelExposes:
		return b.anyUnread("spectrum apps")
	case model.RelOriginOf:
		facts, reported := b.assetFacts(to)
		if !reported {
			return true
		}
		if to.Kind == model.KindService {
			for feature := range facts {
				if (featureType(feature) == "spectrum apps" || featureType(feature) == "legacy-unknown") && b.unread(feature) {
					return true
				}
			}
			return false
		}
		for feature := range facts {
			if featureType(feature) == "legacy-unknown" {
				return true
			}
			if featureType(feature) != "load balancers" {
				continue
			}
			if b.unread(feature) {
				return true
			}
			_, zone, scoped := strings.Cut(feature, "|")
			if !scoped {
				if b.anyUnread("load balancer pools") {
					return true
				}
				continue
			}
			account := b.accountByZone[zone]
			if account == "" {
				if b.anyUnread("load balancer pools") {
					return true
				}
			} else if b.unread("load balancer pools|" + account) {
				return true
			}
		}
		return false
	case model.RelInZone:
		facts, reported := b.assetFacts(from)
		if !reported {
			return true
		}
		for feature, f := range facts {
			if f.Zone == to.Key && b.unread(feature) {
				return true
			}
		}
		return false
	default:
		return true
	}
}
