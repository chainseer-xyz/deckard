package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/chainseer-xyz/deckard/internal/store"
)

func (s *Server) patrolChanges(w http.ResponseWriter, r *http.Request) {
	q := newQuery(r, "cursor", "limit")
	limit := q.limitOr(12)
	query := store.PatrolQuery{Until: s.clock.Now().UTC().Truncate(time.Microsecond), Limit: limit + 1}
	if cursor, present := q.single("cursor"); present && !parsePatrolCursor(cursor, &query) {
		q.fail("invalid patrol cursor")
	}
	if q.reject(w) {
		return
	}
	query.Since = query.Until.Add(-24 * time.Hour)
	page, err := s.d.Store.PatrolChanges(r.Context(), query)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	var next string
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1]
		next = fmt.Sprintf("%d.%d.%d", query.Until.UnixMicro(), last.At.UnixMicro(), last.ID)
	}
	writeJSON(w, http.StatusOK, struct {
		store.PatrolPage
		Since time.Time `json:"since"`
		Until time.Time `json:"until"`
		Next  string    `json:"next_cursor,omitempty"`
	}{page, query.Since, query.Until, next})
}

func parsePatrolCursor(cursor string, query *store.PatrolQuery) bool {
	if len(cursor) > 64 {
		return false
	}
	fields := strings.Split(cursor, ".")
	if len(fields) != 3 {
		return false
	}
	until, err1 := strconv.ParseInt(fields[0], 10, 64)
	at, err2 := strconv.ParseInt(fields[1], 10, 64)
	id, err3 := strconv.ParseInt(fields[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || id <= 0 || until <= 0 || until > query.Until.UnixMicro() ||
		at > until || at < until-(24*time.Hour).Microseconds() {
		return false
	}
	query.Until, query.Before, query.BeforeID = time.UnixMicro(until).UTC(), time.UnixMicro(at).UTC(), id
	return true
}
