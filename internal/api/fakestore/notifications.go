package fakestore

import (
	"slices"
	"sort"
	"time"

	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/store"
)

// NotificationHistory supplies per-receiver delivery state to in-memory test stores.
type NotificationHistory struct{ sent map[string]map[int64]receipt }
type receipt struct {
	active   bool
	labels   store.NotificationIdentity
	reopened int
	resolved *time.Time
	at       time.Time
}

func (h *NotificationHistory) Due(q store.NotificationQuery, f model.Finding) bool {
	if slices.Contains(q.ExcludedChecks, f.Check) || q.Floor != model.SeverityInfo && !f.Severity.AtLeast(q.Floor) {
		return false
	}
	old, found := h.sent[q.Notifier][f.ID]
	if q.Status == model.StatusResolved {
		return f.ResolvedAt != nil && ((!found && !f.ResolvedAt.Before(q.ResolvedSince)) || (!old.active && old.resolved != nil && !old.resolved.Equal(*f.ResolvedAt)))
	}
	return !found || !old.active || (old.labels == store.NotificationIdentityOf(f) && (old.reopened != f.ReopenedCount || !old.at.After(q.RefreshBefore)))
}

func (h *NotificationHistory) Record(name string, fs []model.Finding, at time.Time, active bool) {
	if h.sent == nil {
		h.sent = make(map[string]map[int64]receipt)
	}
	if h.sent[name] == nil {
		h.sent[name] = make(map[int64]receipt)
	}
	for _, f := range fs {
		h.sent[name][f.ID] = receipt{active, store.NotificationIdentityOf(f), f.ReopenedCount, f.ResolvedAt, at}
	}
}

func (h *NotificationHistory) Retired(q store.NotificationQuery, lookup func(int64) (model.Finding, bool)) []model.Finding {
	var result []model.Finding
	for id, old := range h.sent[q.Notifier] {
		if !old.active || id <= q.AfterID {
			continue
		}
		current, visible := lookup(id)
		if visible && (current.Status == "" || current.Status == model.StatusOpen) && !slices.Contains(q.ExcludedChecks, current.Check) && (q.Floor == model.SeverityInfo || current.Severity.AtLeast(q.Floor)) && store.NotificationIdentityOf(current) == old.labels {
			continue
		}
		old.labels.Apply(&current)
		result = append(result, current)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result[:min(q.Limit, len(result))]
}
