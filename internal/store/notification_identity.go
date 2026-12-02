package store

import (
	"slices"
	"strings"

	"github.com/chainseer-xyz/deckard/internal/model"
)

// NotificationIdentity contains the finding fields used to build Alertmanager labels.
// Keep in sync with alertmanager.buildAlert and postgres.notificationLabels.
type NotificationIdentity struct {
	Check       string         `json:"check"`
	Fingerprint string         `json:"fingerprint"`
	Severity    model.Severity `json:"severity"`
	Asset       string         `json:"asset"`
	Zone        string         `json:"zone"`
	Source      string         `json:"source"`
	KEV         bool           `json:"kev"`
}

func NotificationIdentityOf(f model.Finding) NotificationIdentity {
	return NotificationIdentity{
		Check: f.Check, Fingerprint: f.Fingerprint, Severity: f.Severity, Asset: f.AssetKey,
		Zone: f.Zone, Source: f.Source, KEV: slices.ContainsFunc(f.Tags, func(t string) bool { return strings.EqualFold(t, "kev") }),
	}
}

// Apply restores the labels of the alert that was accepted by the receiver.
func (labels NotificationIdentity) Apply(f *model.Finding) {
	f.Check, f.Fingerprint, f.Severity = labels.Check, labels.Fingerprint, labels.Severity
	f.AssetKey, f.Zone, f.Source = labels.Asset, labels.Zone, labels.Source
	f.Tags = nil
	if labels.KEV {
		f.Tags = []string{"kev"}
	}
}
