package fakestore

import (
	"time"

	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/store"
)

// NotificationHistory supplies per-receiver delivery state to in-memory test stores.
type NotificationHistory struct{ sent map[string]map[int64]receipt }
type receipt struct {
	severity model.Severity
	reopened int
	resolved *time.Time
	at       time.Time
}

func (h *NotificationHistory) Due(q store.NotificationQuery, f model.Finding) bool {
	if q.Floor != model.SeverityInfo && !f.Severity.AtLeast(q.Floor) {
		return false
	}
	old, found := h.sent[q.Notifier][f.ID]
	if q.Status == model.StatusResolved {
		return f.ResolvedAt != nil && (found || !f.ResolvedAt.Before(q.ResolvedSince)) && (old.resolved == nil || !old.resolved.Equal(*f.ResolvedAt))
	}
	return !found || old.resolved != nil || old.severity != f.Severity || old.reopened != f.ReopenedCount || !old.at.After(q.RefreshBefore)
}

func (h *NotificationHistory) Record(name string, fs []model.Finding, at time.Time) {
	if h.sent == nil {
		h.sent = make(map[string]map[int64]receipt)
	}
	if h.sent[name] == nil {
		h.sent[name] = make(map[int64]receipt)
	}
	for _, f := range fs {
		h.sent[name][f.ID] = receipt{f.Severity, f.ReopenedCount, f.ResolvedAt, at}
	}
}
