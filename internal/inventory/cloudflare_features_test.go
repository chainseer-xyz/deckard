package inventory_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chainseer-xyz/deckard/internal/check"
	"github.com/chainseer-xyz/deckard/internal/config"
	"github.com/chainseer-xyz/deckard/internal/finding"
	"github.com/chainseer-xyz/deckard/internal/inventory"
	"github.com/chainseer-xyz/deckard/internal/inventory/pgtest"
	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/source/cloudflare"
	"github.com/chainseer-xyz/deckard/internal/store"
)

// Real Cloudflare HTTP pagination/client -> inventory -> PostgreSQL lifecycle.
// A denied optional feature must not prevent a deleted DNS asset resolving.
func TestCloudflareFeatureCompleteness(t *testing.T) {
	ctx := t.Context()
	st := pgtest.New(t)
	denied := false
	deleted := false
	hardFail := false
	lbDenied := false
	sharedPresent := false
	secondMoved := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/client/v4")
		w.Header().Set("Content-Type", "application/json")
		fail := func(status int) {
			w.WriteHeader(status)
			if err := json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []map[string]any{{"code": 10000, "message": "fixture failure"}}}); err != nil {
				t.Error(err)
			}
		}
		var result any = []any{}
		switch path {
		case "/zones":
			result = []map[string]any{{"id": "z1", "name": "example.test", "status": "active", "account": map[string]any{"id": "a1"}}, {"id": "z2", "name": "other.test", "status": "active", "account": map[string]any{"id": "a2"}}}
		case "/accounts/a1/load_balancers/pools":
			if hardFail {
				fail(503)
				return
			}
			if denied {
				fail(403)
				return
			}
			result = []map[string]any{{"id": "p1", "name": "pool", "enabled": true, "origins": []map[string]any{{"name": "exclusive", "address": "pool-only.example.test"}, {"name": "shared", "address": "shared.example.test"}}}}
		case "/accounts/a2/load_balancers/pools":
			name := "pool-b"
			if secondMoved {
				name = "pool-b-new"
			}
			result = []map[string]any{{"id": "p2", "name": name, "enabled": true, "origins": []map[string]any{{"name": "shared", "address": "shared.example.test"}}}, {"id": "p3", "name": "pool-c", "enabled": true, "origins": []map[string]any{{"name": "other", "address": "other.other.test"}}}}
		case "/zones/z2/load_balancers":
			pool := "p2"
			if secondMoved {
				pool = "p3"
			}
			result = []map[string]any{{"id": "lb2", "name": "lb.other.test", "default_pools": []string{pool}}}
		case "/accounts/a1/cfd_tunnel", "/accounts/a2/cfd_tunnel", "/zones/z2/dns_records", "/zones/z2/spectrum/apps":
		case "/zones/z1/dns_records":
			target := "shared.example.test"
			if deleted {
				target = "new-target.example.test"
			}
			records := []map[string]any{{"id": "c1", "type": "CNAME", "name": "switch.example.test", "content": target, "ttl": 300}}
			if !deleted {
				records = append(records, map[string]any{"id": "d1", "type": "A", "name": "deleted.example.test", "content": "192.0.2.1", "ttl": 300}, map[string]any{"id": "s1", "type": "A", "name": "shared.example.test", "content": "192.0.2.2", "ttl": 300}, map[string]any{"id": "a1", "type": "CNAME", "name": "access.example.test", "content": "old-team.cloudflareaccess.com", "ttl": 300})
			}
			if deleted && sharedPresent {
				records = append(records, map[string]any{"id": "s1", "type": "A", "name": "shared.example.test", "content": "192.0.2.9", "ttl": 300})
			}
			result = records
		case "/zones/z1/load_balancers":
			if lbDenied {
				fail(403)
				return
			}
			result = []map[string]any{{"id": "lb1", "name": "lb.example.test", "default_pools": []string{"p1"}}}
		case "/zones/z1/spectrum/apps":
		default:
			t.Errorf("unexpected path %s", path)
			fail(500)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result, "result_info": map[string]any{"page": 1, "per_page": 50, "total_pages": 1}}); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	src, err := cloudflare.New(config.SourceConfig{Name: "cf", Type: "cloudflare", Token: "fictional-test-token", BaseURL: srv.URL + "/client/v4"}, nil, quiet, cloudflare.WithRetry(1, time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	svc := inventory.New(st, &fakeCls{}, quiet)
	// Seed exactly the pre-upgrade shape without feature provenance, so the fix
	// handles existing deployments without needing one all-permission scan.
	first, err := src.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := range first.Assets {
		first.Assets[i].DiscoveryFacts = nil
	}
	if _, err := svc.Sync(ctx, &fakeSrc{name: "cf", typ: "cloudflare", d: first}); err != nil {
		t.Fatal(err)
	}
	seed := func(name string) int64 {
		t.Helper()
		a, e := st.GetAssetByKey(ctx, model.KindHostname, name)
		if e != nil {
			t.Fatal(e)
		}
		proc := finding.NewProcessor(st, finding.ProcessorConfig{ResolveAfter: 1, StableAfter: 1}, quiet)
		if _, e := proc.Process(ctx, *a, "dns.fixture", &check.Result{Findings: []model.FindingInput{{Key: "issue", Title: "fixture", Severity: model.SeverityHigh}}}); e != nil {
			t.Fatal(e)
		}
		return a.ID
	}
	deletedID := seed("deleted.example.test")
	poolID := seed("pool-only.example.test")
	accessID := seed("old-team.cloudflareaccess.com")
	before, err := st.GetAsset(ctx, poolID)
	if err != nil {
		t.Fatal(err)
	}
	denied = true
	deleted = true
	// Unreadable features must not dilute or bypass the covered DNS shrink guard.
	guarded := inventory.New(st, &fakeCls{}, quiet, inventory.WithShrinkGuard(0.01, 0))
	if _, err := guarded.Sync(ctx, src); !errors.Is(err, inventory.ErrSuspiciousShrink) {
		t.Fatalf("covered DNS shrink verdict: %v", err)
	}
	protectedAfterGuard, err := st.GetAsset(ctx, poolID)
	if err != nil {
		t.Fatal(err)
	}
	if !protectedAfterGuard.LastSeen.Equal(before.LastSeen) {
		t.Fatal("additive shrink refusal overwrote protected pool fact")
	}
	for range 2 {
		if _, err := svc.Sync(ctx, src); err != nil {
			t.Fatal(err)
		}
	}
	status := func(id int64) model.FindingStatus {
		t.Helper()
		fs, _, e := st.ListFindings(ctx, store.FindingFilter{AssetID: id})
		if e != nil || len(fs) != 1 {
			t.Fatalf("finding%+v %v", fs, e)
		}
		return fs[0].Status
	}
	if status(deletedID) != model.StatusResolved || status(accessID) != model.StatusResolved {
		t.Fatal("deleted DNS/CNAME target findings did not resolve")
	}
	if status(poolID) != model.StatusOpen {
		t.Fatal("unreadable pool finding changed")
	}
	after, err := st.GetAsset(ctx, poolID)
	if err != nil {
		t.Fatal(err)
	}
	if after.RemovedAt != nil || !after.LastSeen.Equal(before.LastSeen) {
		t.Fatal("unreadable pool fact was changed")
	}
	shared, err := st.GetAssetByKey(ctx, model.KindHostname, "shared.example.test")
	if err != nil || shared.RemovedAt != nil {
		t.Fatalf("shared origin lost%v", err)
	}
	sharedPresent = true
	if _, err := svc.Sync(ctx, src); err != nil {
		t.Fatal(err)
	}
	updatedShared, err := st.GetAsset(ctx, shared.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updatedShared.SourceFacts["cf"].Attrs["pools"] == nil {
		t.Fatal("present DNS observation erased unreadable pool contribution")
	}
	content, _ := updatedShared.Attrs["content"].([]any)
	if len(content) != 1 || content[0] != "192.0.2.9" || !updatedShared.LastSeen.After(shared.LastSeen) {
		t.Fatalf("covered shared DNS contribution stayed stale: %+v", updatedShared.Attrs)
	}
	if len(shared.Attrs) != 3 || shared.Attrs["record_types"] != nil || shared.Zone != "" {
		t.Fatalf("deleted DNS contribution survived on shared pool origin: %+v zone=%s", shared.Attrs, shared.Zone)
	}
	sw, err := st.GetAssetByKey(ctx, model.KindHostname, "switch.example.test")
	if err != nil {
		t.Fatal(err)
	}
	edges, err := st.Edges(ctx, sw.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range edges {
		if e.Outbound && e.Type == model.RelCNAMETo && e.Other.Key == "shared.example.test" {
			t.Fatal("fully read DNS retained stale CNAME edge to unreadable pool asset")
		}
	}
	// A denied LB feature must retain its origin relationships even when pools
	// are readable. The skipped feature is not permission to invent absence.
	denied = false
	lbDenied = true
	if _, err := svc.Sync(ctx, src); err != nil {
		t.Fatal(err)
	}
	edges, err = st.Edges(ctx, poolID)
	if err != nil {
		t.Fatal(err)
	}
	originKept := false
	for _, e := range edges {
		if e.Outbound && e.Type == model.RelOriginOf && e.Other.Key == "lb.example.test" {
			originKept = true
		}
	}
	if !originKept {
		t.Fatal("unreadable LB relation was removed")
	}
	// Once typed per-endpoint facts exist, a failure in account a1 cannot
	// freeze a fully read a2 pool fact or its unrelated LB relationship.
	lbDenied = false
	if _, err := svc.Sync(ctx, src); err != nil {
		t.Fatal(err)
	}
	denied = true
	secondMoved = true
	if _, err := svc.Sync(ctx, src); err != nil {
		t.Fatal(err)
	}
	freshShared, err := st.GetAsset(ctx, shared.ID)
	if err != nil {
		t.Fatal(err)
	}
	pools, _ := freshShared.Attrs["pools"].([]any)
	hasA, hasNewB, hasOldB := false, false, false
	for _, name := range pools {
		hasA = hasA || name == "pool"
		hasNewB = hasNewB || name == "pool-b-new"
		hasOldB = hasOldB || name == "pool-b"
	}
	if !hasA || !hasNewB || hasOldB {
		t.Fatalf("account-scoped facts not independently reconciled: %v", pools)
	}
	edges, err = st.Edges(ctx, shared.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range edges {
		if e.Outbound && e.Type == model.RelOriginOf && e.Other.Key == "lb.other.test" {
			t.Fatal("denied a1 preserved stale a2 LB relationship")
		}
	}
	// A real failure still aborts the entire snapshot without retiring assets.
	hardFail = true
	if _, err := svc.Sync(ctx, src); err == nil {
		t.Fatal("503 accepted")
	}
	if status(poolID) != model.StatusOpen {
		t.Fatal("failed run resolved pool")
	}
}
