package fakestore

import (
	"context"
	"maps"
	"sort"
	"time"

	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/store"
)

// ListEventsAfter matches the ascending ID pagination used by event streams.
func (s *Store) ListEventsAfter(_ context.Context, since time.Time, afterID int64, limit int) ([]store.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eventsCalls++
	if s.EventsErr != nil {
		return nil, s.EventsErr
	}
	var out []store.Event
	for _, event := range s.Events {
		if event.ID > afterID && !event.At.Before(since) {
			out = append(out, event)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) PatrolChanges(_ context.Context, q store.PatrolQuery) (store.PatrolPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	page := store.PatrolPage{Counts: map[string]int64{}, Items: []store.Event{}}
	for _, e := range s.Events {
		if e.At.Before(q.Since) || e.At.After(q.Until) {
			continue
		}
		page.Counts[e.Type]++
		if !q.Before.IsZero() && (e.At.After(q.Before) || e.At.Equal(q.Before) && e.ID >= q.BeforeID) {
			continue
		}
		switch e.Type {
		case "asset_added", "asset_changed", "asset_removed", "asset_revived":
		default:
			continue
		}
		kind, _ := e.Data["kind"].(string)
		leftOwned := e.Type == "asset_changed" && e.Data["previous_scope"] == "owned"
		if !model.NetworkKind(model.AssetKind(kind)) || (e.Data["scope"] != "owned" && !leftOwned) {
			continue
		}
		for _, a := range s.Assets {
			if string(a.Kind) == kind && a.Key == e.Subject {
				e.Data = maps.Clone(e.Data)
				e.Data["asset_id"] = a.ID
				break
			}
		}
		page.Items = append(page.Items, e)
	}
	sort.Slice(page.Items, func(i, j int) bool {
		a, b := page.Items[i], page.Items[j]
		return a.At.After(b.At) || a.At.Equal(b.At) && a.ID > b.ID
	})
	if len(page.Items) > q.Limit {
		page.Items = page.Items[:q.Limit]
	}
	return page, s.EventsErr
}
