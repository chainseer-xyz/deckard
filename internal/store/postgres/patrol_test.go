package postgres_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/chainseer-xyz/deckard/internal/api"
	"github.com/chainseer-xyz/deckard/internal/api/auth"
	"github.com/chainseer-xyz/deckard/internal/store"
	"github.com/chainseer-xyz/deckard/internal/store/postgres"
)

func TestPatrolDashboardAcrossNoisyDay(t *testing.T) {
	ctx := t.Context()
	st, err := postgres.New(ctx, freshDB(t, true), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	at := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	_, err = st.Pool().Exec(ctx, `
		INSERT INTO assets (id, kind, key, source, scope, first_seen, last_seen, removed_at)
		VALUES (41, 'hostname', 'api.example.test', 'dns', 'external', now(), now(), now()),
		       (42, 'zone', 'api.example.test', 'dns', 'owned', now(), now(), NULL)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Pool().Exec(ctx, `
		INSERT INTO events (type, subject, data, at) VALUES
		('asset_added','old.example.test','{"kind":"hostname","scope":"owned"}',$1::timestamptz - interval '2 days'),
		('asset_changed','handoff.example.test','{"kind":"hostname","scope":"shared","previous_scope":"owned"}',$1 - interval '1 minute'),
		('asset_removed','api.example.test','{"kind":"hostname","scope":"owned","source":"dns"}',$1),
		('asset_revived','www.example.test','{"kind":"hostname","scope":"owned","source":"dns"}',$1),
		('asset_added','shared.example.test','{"kind":"hostname","scope":"shared"}',$1),
		('asset_changed','example-workload','{"kind":"workload","scope":"owned"}',$1)`, at)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Pool().Exec(ctx, `INSERT INTO events (type, subject, at)
		SELECT 'finding_opened','example-workload', $1::timestamptz + interval '1 minute'
		FROM generate_series(1, 150000)`, at)
	if err != nil {
		t.Fatal(err)
	}

	h := api.New(api.Deps{Store: st, Authenticator: auth.NewToken("patrol-test"),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}).Handler()
	get := func(query string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/changes/patrol?"+query, nil)
		req.Header.Set("Authorization", "Bearer patrol-test")
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		if resp.Code != want {
			t.Fatalf("GET %q status %d: %s", query, resp.Code, resp.Body.String())
		}
		return resp
	}
	type result struct {
		store.PatrolPage
		Since time.Time `json:"since"`
		Until time.Time `json:"until"`
		Next  string    `json:"next_cursor"`
	}
	read := func(query string) result {
		t.Helper()
		var page result
		if err := json.Unmarshal(get(query, http.StatusOK).Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		return page
	}
	first := read("limit=1")
	if first.Until.Sub(first.Since) != 24*time.Hour || len(first.Items) != 1 || first.Items[0].Type != "asset_revived" || first.Next == "" ||
		first.Counts["finding_opened"] != 150000 || first.Counts["asset_revived"] != 1 || first.Counts["asset_removed"] != 1 ||
		first.Counts["asset_added"] != 1 || first.Counts["asset_changed"] != 2 {
		t.Fatalf("first page %+v", first)
	}
	_, err = st.Pool().Exec(ctx, `INSERT INTO events (type, subject, data, at)
		VALUES ('asset_added','later.example.test','{"kind":"hostname","scope":"owned"}',$1)`, first.Until.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	last := read("limit=1&cursor=" + url.QueryEscape(first.Next))
	if last.Next == "" || !last.Until.Equal(first.Until) || !last.Since.Equal(first.Since) || last.Counts["asset_added"] != 1 ||
		len(last.Items) != 1 || last.Items[0].Subject != "api.example.test" || last.Items[0].Data["asset_id"] != float64(41) {
		t.Fatalf("second page %+v", last)
	}
	handoff := read("limit=1&cursor=" + url.QueryEscape(last.Next))
	if len(handoff.Items) != 1 || handoff.Items[0].Subject != "handoff.example.test" || handoff.Next != "" {
		t.Fatalf("ownership handoff %+v", handoff)
	}
	get("cursor=bad", http.StatusBadRequest)
	get("limit=501", http.StatusBadRequest)
}
