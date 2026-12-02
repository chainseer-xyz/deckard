package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chainseer-xyz/deckard/internal/api"
	"github.com/chainseer-xyz/deckard/internal/api/auth"
	"github.com/chainseer-xyz/deckard/internal/config"
	"github.com/chainseer-xyz/deckard/internal/finding"
	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/store"
)

type deletionClock struct{ at time.Time }

func (c *deletionClock) Now() time.Time { return c.at }

// The HTTP boundary uses real PostgreSQL and the real Kubernetes metadata and
// discovery clients against a protocol fixture, never a fake finding store.
func TestResourceDeletedHTTPPostgres(t *testing.T) {
	st := newMigratedStore(t)
	const cluster = "11111111-2222-3333-4444-555555555555"
	const scope = "k8s:uid:" + cluster
	state := "gone"
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api":
			_, _ = fmt.Fprint(w, `{"kind":"APIVersions","apiVersion":"v1","versions":["v1"]}`)
		case "/apis":
			_, _ = fmt.Fprint(w, `{"kind":"APIGroupList","apiVersion":"v1","groups":[{"name":"batch","versions":[{"groupVersion":"batch/v1","version":"v1"}],"preferredVersion":{"groupVersion":"batch/v1","version":"v1"}}]}`)
		case "/api/v1":
			_, _ = fmt.Fprint(w, `{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"v1","resources":[{"name":"namespaces","kind":"Namespace","namespaced":false,"verbs":["get"]}]}`)
		case "/apis/batch/v1":
			_, _ = fmt.Fprint(w, `{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"batch/v1","resources":[{"name":"jobs","kind":"Job","namespaced":true,"verbs":["get"]}]}`)
		case "/api/v1/namespaces/kube-system":
			if state == "wrong-cluster" {
				_, _ = fmt.Fprint(w, `{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"name":"kube-system","uid":"different-cluster"}}`)
				return
			}
			if err := json.NewEncoder(w).Encode(map[string]any{"kind": "PartialObjectMetadata", "apiVersion": "meta.k8s.io/v1", "metadata": map[string]any{"name": "kube-system", "uid": cluster}}); err != nil {
				t.Error(err)
			}
		case "/api/v1/namespaces/example":
			if state == "namespace-gone" {
				w.WriteHeader(404)
				_, _ = fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","reason":"NotFound","details":{"name":"example","kind":"namespaces"},"code":404}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"name":"example","uid":"namespace-uid"}}`)
		case "/apis/batch/v1/namespaces/example/jobs/old-migrate":
			if state == "transport" {
				w.WriteHeader(503)
				return
			}
			if state == "wrong404" {
				w.WriteHeader(404)
				_, _ = fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","reason":"NotFound","details":{"name":"different-job","group":"batch","kind":"jobs"},"code":404}`)
				return
			}
			if state == "exists" {
				_, _ = fmt.Fprint(w, `{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1","metadata":{"name":"old-migrate","uid":"new-object"}}`)
				return
			}
			if state == "forbidden" {
				w.WriteHeader(403)
				_, _ = fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`)
				return
			}
			w.WriteHeader(404)
			_, _ = fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","details":{"name":"old-migrate","group":"batch","kind":"jobs"},"code":404}`)
		default:
			t.Errorf("unexpected Kubernetes request %s", r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	defer kube.Close()
	kc := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(kc, []byte(fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters:\n- name: test\n  cluster:\n    server: %s\ncontexts:\n- name: test\n  context:\n    cluster: test\ncurrent-context: test\n", kube.URL)), 0600); err != nil {
		t.Fatal(err)
	}
	clock := &deletionClock{time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)}
	token := strings.Repeat("a", 32)
	deps := api.Deps{Store: st, Clock: clock, Authenticator: auth.NewToken(token), Sources: []config.SourceConfig{{Type: "kubernetes", Name: "test", Kubeconfig: kc, Contexts: []string{"test"}}}, Ingest: config.IngestConfig{Enabled: true, RateLimit: "1000/s", Burst: 1000, MaxConcurrent: 4, Timeout: time.Minute}}
	deps.Ingester = finding.NewProcessor(st, finding.ProcessorConfig{ResolveAfter: 1}, nil, finding.WithClock(clock.Now))
	server := api.New(deps)
	post := func(path string, body any, want int) []byte {
		t.Helper()
		data, _ := json.Marshal(body)
		req := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(string(data)))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s status%d want%d: %s", path, w.Code, want, w.Body.String())
		}
		return w.Body.Bytes()
	}
	rid := "batch/v1/example/Job/old-migrate"
	fi := map[string]any{"key": "C-0271:" + rid, "asset": map[string]any{"kind": "cloud_resource", "key": "k8s://" + scope + "/" + rid}, "title": "old job", "description": "missing memory", "severity": "high", "evidence": map[string]any{"cluster": scope, "resource_id": rid, "kind": "Job", "namespace": "example", "name": "old-migrate"}}
	ingest := func(obs time.Time, items []any) {
		post("/api/v1/ingest", map[string]any{"tool": "kubescape", "scope": scope, "complete": false, "observed_at": obs, "findings": items}, 200)
	}
	ingest(clock.at, []any{fi})
	rows, _, err := st.ListFindings(context.Background(), store.FindingFilter{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("findings%+v %v", rows, err)
	}
	f := rows[0]
	path := fmt.Sprintf("/api/v1/findings/%d/resolve", f.ID)
	get := func() model.Finding {
		t.Helper()
		f, e := st.GetFinding(context.Background(), f.ID)
		if e != nil {
			t.Fatal(e)
		}
		return *f
	}
	clock.at = clock.at.Add(time.Minute)
	ingest(clock.at, []any{})
	if get().Status != model.StatusOpen {
		t.Fatal("empty partial report resolved finding")
	}
	body := map[string]any{"reason": "resource_deleted", "note": "verified deleted migration", "fingerprint": f.Fingerprint, "expected_last_seen": f.LastSeen}
	post("/api/v1/findings/900000000/resolve", body, 404)
	state = "exists"
	post(path, body, 409)
	state = "forbidden"
	post(path, body, 409)
	state = "namespace-gone"
	post(path, body, 409)
	state = "wrong-cluster"
	post(path, body, 409)
	state = "transport"
	post(path, body, 409)
	state = "wrong404"
	post(path, body, 409)
	state = "gone"
	// The same admin endpoint must remain inaccessible to write-only producers.
	producer := strings.Repeat("p", 32)
	restricted := deps
	restricted.AuthOptions = auth.Options{Getenv: func(string) string { return producer }}
	restricted.Ingest.Credentials = map[string]config.CollectorCredentialConfig{"posture": {TokenEnv: "FIXTURE_TOKEN", Tools: []string{"kubescape"}, Scopes: []string{scope}}}
	limited := api.New(restricted)
	requestBody, _ := json.Marshal(body)
	rr := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(string(requestBody)))
	req.Header.Set("Authorization", "Bearer "+producer)
	limited.Handler().ServeHTTP(rr, req)
	if rr.Code != 403 {
		t.Fatalf("producer resolve status%d", rr.Code)
	}
	unauth := api.New(api.Deps{Store: st, Auth: config.AuthConfig{Mode: "none"}})
	rr = httptest.NewRecorder()
	req = httptest.NewRequestWithContext(t.Context(), "POST", path, strings.NewReader(string(requestBody)))
	unauth.Handler().ServeHTTP(rr, req)
	if rr.Code != 403 {
		t.Fatalf("auth-none resolve status%d", rr.Code)
	}
	// A synthetic RBAC chain cannot be interpreted as one deleted object.
	evidence := fi["evidence"].(map[string]any)
	evidence["resource_id"] = rid + "/rbac.authorization.k8s.io/v1/example/RoleBinding/reader"
	synthetic := map[string]any{}
	for k, v := range fi {
		synthetic[k] = v
	}
	synthetic["key"] = "C-0015:synthetic"
	synthetic["asset"] = map[string]any{"kind": "cloud_resource", "key": "k8s://" + scope + "/" + evidence["resource_id"].(string)}
	ingest(clock.at.Add(time.Second), []any{synthetic})
	all, _, e := st.ListFindings(context.Background(), store.FindingFilter{})
	if e != nil {
		t.Fatal(e)
	}
	for _, sf := range all {
		if sf.ID != f.ID {
			post(fmt.Sprintf("/api/v1/findings/%d/resolve", sf.ID), map[string]any{"reason": "resource_deleted", "note": "ambiguous", "fingerprint": sf.Fingerprint, "expected_last_seen": sf.LastSeen, "dry_run": false}, 409)
		}
	}
	evidence["resource_id"] = rid
	dry := post(path, body, 200)
	if !strings.Contains(string(dry), `"dry_run":true`) || get().Status != model.StatusOpen {
		t.Fatal("dryrun changed state")
	}
	body["dry_run"] = false
	clock.at = clock.at.Add(time.Minute)
	post(path, body, 200)
	if get().Status != model.StatusResolved {
		t.Fatal("not resolved")
	}
	events, err := st.ListEvents(context.Background(), time.Time{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	audited := false
	for _, e := range events {
		if e.Type == "finding_resolved" && e.Data["reason"] == "resource_deleted" {
			audited = true
		}
	}
	if !audited {
		t.Fatal("missing audited resolution event")
	}
	// Replay an earlier non-identical partial run after the explicit resolution.
	old := clock.at.Add(-30 * time.Second)
	clock.at = clock.at.Add(time.Minute)
	ingest(old, []any{fi})
	if get().Status != model.StatusResolved {
		t.Fatal("old report reopened deleted finding")
	}
	clock.at = clock.at.Add(time.Minute)
	state = "exists"
	ingest(clock.at, []any{fi})
	if get().Status != model.StatusOpen {
		t.Fatal("new finding failed to reopen")
	}
	// Concurrent ingest and stale-version resolve must serialize without erasing
	// a newly observed current finding.
	f = get()
	body["expected_last_seen"] = f.LastSeen
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, e := st.(store.ResourceDeletionStore).ResolveDeletedResource(context.Background(), f.ID, store.ResourceDeletion{Fingerprint: f.Fingerprint, LastSeen: f.LastSeen.Add(-time.Second), Note: "stale", Actor: "test", Verify: func(context.Context, model.Finding) (map[string]any, error) {
			return map[string]any{"http_status": 404}, nil
		}}, clock.at)
		if errors.Is(e, store.ErrResourceDeletionConflict) {
			e = nil
		} else {
			e = fmt.Errorf("stale version result: %w", e)
		}
		errs <- e
	}()
	go func() {
		defer wg.Done()
		in := ingestInput(scope, clock.at.Add(time.Minute), false, "parallel")
		in.Tool = "kubescape"
		in.Check = "ext.kubescape"
		in.Source = "ingest:kubescape"
		_, e := st.IngestFindings(context.Background(), in)
		errs <- e
	}()
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
}
