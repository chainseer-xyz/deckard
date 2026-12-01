package cloudflare

import (
	"strings"

	"github.com/chainseer-xyz/deckard/internal/model"
)

// factFeatures handles both new provenance and pre-upgrade facts. Unknown
// legacy facts fail closed until every feature can be read successfully.
func (b *builder) factFeatures(a model.Asset) ([]string, bool) {
	f, ok := a.SourceFacts[b.src]
	if !ok {
		if a.Source == b.src {
			f = model.SourceFact{Zone: a.Zone, Attrs: a.Attrs}
		} else {
			for _, r := range a.Reporters {
				if r == b.src {
					return nil, true
				}
			}
			return nil, false
		}
	}
	if len(f.Features) > 0 {
		return f.Features, true
	}
	var features []string
	attrs := f.Attrs
	if a.Kind == model.KindZone {
		return []string{"zones"}, true
	}
	if attrs["record_types"] != nil || attrs["proxied"] != nil || attrs["exposed"] != nil || a.Key == ProxyKey {
		features = append(features, "dns")
	}
	if attrs["load_balancer"] == true {
		features = append(features, "load balancers")
	}
	if attrs["pools"] != nil {
		features = append(features, "load balancer pools")
	}
	if attrs["spectrum"] == true {
		features = append(features, "spectrum apps")
	}
	if attrs["type"] == "tunnel" && strings.HasPrefix(a.Key, "cloudflare:tunnel:") {
		features = append(features, "tunnels")
	}
	// Every pool origin has a pools marker. Other origins can be Spectrum;
	// with legacy merged IP fields this is conservatively an additional claim.
	if attrs["origin"] == true && attrs["pools"] == nil {
		features = append(features, "spectrum apps")
	}
	// The native builder's only attribute-free hostname is a DNS CNAME target
	// (including Access/WARP targets). LB and Spectrum producers mark theirs.
	if a.Kind == model.KindHostname && len(attrs) == 0 {
		features = append(features, "dns")
	}
	return features, true
}

func (b *builder) preserveAsset(a model.Asset) bool {
	features, reported := b.factFeatures(a)
	if !reported {
		return false
	}
	if len(features) == 0 {
		return true
	}
	for _, f := range features {
		switch f {
		case "zones", "dns", "load balancers", "load balancer pools", "tunnels", "spectrum apps":
		default:
			return true
		}
		if b.unavailable[f] {
			return true
		}
	}
	return false
}

func (b *builder) preserveRelation(from, to model.Asset, kind model.RelationType) bool {
	switch kind {
	case model.RelResolvesTo, model.RelCNAMETo, model.RelProxiedBy:
		return b.unavailable["dns"]
	case model.RelExposes:
		return b.unavailable["spectrum apps"]
	case model.RelOriginOf:
		if to.Kind == model.KindService {
			return b.unavailable["spectrum apps"]
		}
		return b.unavailable["load balancer pools"] || b.unavailable["load balancers"]
	case model.RelInZone:
		return b.preserveAsset(from)
	default:
		return true
	}
}
