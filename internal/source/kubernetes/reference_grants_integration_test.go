package kubernetes

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/chainseer-xyz/deckard/internal/config"
	"github.com/chainseer-xyz/deckard/internal/inventory"
	"github.com/chainseer-xyz/deckard/internal/inventory/pgtest"
	"github.com/chainseer-xyz/deckard/internal/model"
	"github.com/chainseer-xyz/deckard/internal/scope"
)

func TestTopologyCrossNamespaceGrantLifecycle(t *testing.T) {
	const group = "gateway.networking.k8s.io"
	type object = map[string]any
	from := func(namespace string) object {
		return object{"group": group, "kind": "HTTPRoute", "namespace": namespace}
	}
	to := func(name string) object { return object{"group": "", "kind": "Service", "name": name} }
	grant := func(name string, from, to object) object {
		return object{"apiVersion": group + "/v1beta1", "kind": "ReferenceGrant", "metadata": object{"namespace": "apps", "name": name},
			"spec": object{"from": []object{from}, "to": []object{to}}}
	}
	backend := func(name string, port int) object { return object{"name": name, "namespace": "apps", "port": port} }
	route := object{"apiVersion": group + "/v1", "kind": "HTTPRoute", "metadata": object{"namespace": "web", "name": "front"},
		"spec": object{"hostnames": []string{"front.example.test"}, "rules": []object{{"backendRefs": []object{
			backend("front", 443), backend("private", 443), backend("wrong-port", 8443),
		}}}}}
	var phase, lookups atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var page object
		switch r.URL.Path {
		case "/apis/" + group + "/v1/httproutes":
			page = object{"apiVersion": group + "/v1", "kind": "HTTPRouteList", "items": []object{route}}
		case "/apis/" + group + "/v1/namespaces/apps/referencegrants":
			lookups.Add(1)
			if phase.Load() < 4 {
				http.NotFound(w, r)
				return
			}
			// The stable API now serves the same spec and an unrestricted Service target.
			all := grant("all-services", from("web"), object{"group": "", "kind": "Service"})
			all["apiVersion"] = group + "/v1"
			page = object{"apiVersion": group + "/v1", "kind": "ReferenceGrantList", "items": []object{all}}
		case "/apis/" + group + "/v1beta1/namespaces/apps/referencegrants":
			page = object{"apiVersion": group + "/v1beta1", "kind": "ReferenceGrantList"}
			if r.URL.Query().Get("continue") == "" {
				// Neither a different route namespace nor a different target kind permits access.
				page["items"] = []object{grant("another-namespace", from("other"), to("private")),
					grant("another-kind", from("web"), object{"group": "", "kind": "Secret", "name": "private"})}
				page["metadata"] = object{"continue": "next"}
			} else if phase.Load() == 1 {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			} else if phase.Load() == 2 {
				page["items"] = []object{grant("malformed", from("web"), object{"group": 1, "kind": "Service"})}
			} else if phase.Load() == 0 {
				page["items"] = []object{grant("allow-one", from("web"), to("front"))}
			} else {
				page["items"] = []object{}
			}
		default:
			t.Errorf("unexpected request %s", r.URL)
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(page); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	client, err := dynamic.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	st := pgtest.New(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	guard, err := scope.NewGuard(config.ScopeConfig{}, scope.WithLogger(log))
	if err != nil {
		t.Fatal(err)
	}
	inv := inventory.New(st, guard, log)
	pod := topologyPod("other", "retired", "old-uid")
	cs := topologyClient("fixture", topologyService("apps", "front"), topologyService("apps", "private"), topologyService("apps", "wrong-port"), pod)
	src := NewWithClusters("cluster", []Cluster{{Name: "fixture", Client: cs, Dynamic: client}}, log, WithTopology(true))
	for i, want := range [][]string{{"front"}, {"front"}, {"front"}, {}, {"front", "private"}} {
		phase.Store(int32(i))
		if i == 1 {
			if err := cs.CoreV1().Pods("other").Delete(ctx, pod.Name, metav1.DeleteOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := inv.Sync(ctx, src); err != nil {
			t.Fatal(err)
		}
		host, err := st.GetAssetByKey(ctx, model.KindHostname, "front.example.test")
		if err != nil {
			t.Fatal(err)
		}
		edges, err := st.Edges(ctx, host.ID)
		if err != nil {
			t.Fatal(err)
		}
		var targets []string
		for _, edge := range edges {
			if edge.Outbound && edge.Type == model.RelTargets && edge.Other.Kind == model.KindCloudResource {
				targets = append(targets, edge.Other.Attrs["name"].(string))
			}
		}
		slices.Sort(targets)
		if !slices.Equal(targets, want) {
			t.Fatalf("sync %d Service targets %v, want %v", i, targets, want)
		}
		oldPod, err := st.GetAssetByKey(ctx, model.KindWorkload, resourceKey("uid:fixture", "other", "pod", "old-uid"))
		if err != nil || (oldPod.RemovedAt != nil) != (i >= 3) {
			t.Fatalf("sync %d stale pod %+v, err %v", i, oldPod, err)
		}
	}
	if lookups.Load() != 5 {
		t.Fatalf("expected one ReferenceGrant lookup per namespace per sync, got %d", lookups.Load())
	}
}
