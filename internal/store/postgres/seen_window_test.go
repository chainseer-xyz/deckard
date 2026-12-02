package postgres_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/chainseer-xyz/deckard/internal/api"
	"github.com/chainseer-xyz/deckard/internal/config"
	"github.com/chainseer-xyz/deckard/internal/store/postgres"
)

type seenWindowClock struct{ time.Time }

func (c seenWindowClock) Now() time.Time { return c.Time }

func TestFindingSeenWindowHTTP(t *testing.T) {
	ctx := t.Context()
	url := freshDB(t, true)
	s, err := postgres.New(ctx, url, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	_, err = conn.Exec(ctx, `
	  INSERT INTO assets(kind,key,source,scope,first_seen,last_seen) VALUES ('cloud_resource','fixture','test','external',now(),now());
	  INSERT INTO findings(fingerprint,check_name,source,asset_id,severity,severity_rank,title,evidence,status,first_seen,last_seen)
	  SELECT label, chk, src, (SELECT id FROM assets LIMIT 1), 'high', 3, label,
	   jsonb_build_object('runtime_last_seen', evt), 'open', '2026-11-01', received::timestamptz
	  FROM (VALUES
	    ('recent','ext.tetragon','ingest:tetragon','2026-12-02T04:00:00.000000001+17:00','2026-12-01T11:30:00Z'),
	    ('delayed','ext.tetragon','ingest:tetragon','2026-11-29T11:00:00Z','2026-12-01T11:30:00Z'),
	    ('legacy','ext.falco','ingest:falco',NULL,'2026-12-01T11:30:00Z'),
	    ('invalid','ext.falco','ingest:falco','2026-02-31T00:00:00Z','2026-12-01T11:30:00Z'),
	    ('special','ext.falco','ingest:falco','tomorrow','2026-12-01T11:30:00Z'),
	    ('future','ext.falco','ingest:falco','2026-12-01T12:02:00Z','2026-12-01T11:59:00Z'),
	    ('builtin','tls.cert','','2026-11-01T11:00:00Z','2026-12-01T11:30:00Z'),
	    ('yesterday','ext.kubescape','ingest:kubescape',NULL,'2026-11-30T20:00:00Z')
	  ) fixtures(label,chk,src,evt,received)`)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	handler := api.New(api.Deps{Store: s, Auth: config.AuthConfig{Mode: "none"}, Clock: seenWindowClock{now}}).Handler()
	for _, tc := range []struct {
		query string
		total int
		items []string
	}{
		{"", 8, nil},
		{"seen_within=1h&seen_as_of=2026-11-29T11:05:00Z", 1, []string{"delayed"}},
		{"seen_within=1h", 2, []string{"recent", "builtin"}},
		{"seen_within=24h", 3, []string{"recent", "builtin", "yesterday"}},
		{"seen_within=7d&check=ext.tetragon", 2, []string{"recent", "delayed"}},
		{"seen_within=1h&group_by=check", 2, []string{"ext.tetragon", "tls.cert"}},
		{"seen_within=24h&group_by=check&group_key=ext.tetragon", 1, []string{"recent"}},
	} {
		t.Run(tc.query, func(t *testing.T) {
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/findings?"+tc.query, nil)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
			}
			var page struct {
				Total int
				Items []struct {
					Title string
					Key   string
					Total int
				}
			}
			if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
				t.Fatal(err)
			}
			if page.Total != tc.total || len(page.Items) != tc.total {
				t.Fatalf("unexpected page: %+v", page)
			}
			present := map[string]bool{}
			for _, item := range page.Items {
				if item.Key != "" {
					if item.Total != 1 {
						t.Fatalf("%s group has %d matching findings", item.Key, item.Total)
					}
					present[item.Key] = true
				} else {
					present[item.Title] = true
				}
			}
			for _, want := range tc.items {
				if !present[want] {
					t.Errorf("%q missing from %+v", want, present)
				}
			}
		})
	}
}
