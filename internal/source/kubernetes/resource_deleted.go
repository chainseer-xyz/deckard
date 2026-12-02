package kubernetes

import (
	"context"
	"fmt"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/chainseer-xyz/deckard/internal/config"
	"github.com/chainseer-xyz/deckard/internal/model"
)

// VerifyResourceDeleted accepts only a single canonical Kubescape object whose
// exact configured cluster and namespace still exist. Synthetic RBAC chains,
// missing API kinds, denied reads and connection failures cannot prove deletion.
func VerifyResourceDeleted(ctx context.Context, sources []config.SourceConfig, f model.Finding) (map[string]any, error) {
	// Verification holds the inventory lock. Bound the entire metadata lookup,
	// including discovery on an unavailable API server.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	const prefix = "k8s:uid:"
	if f.Check != "ext.kubescape" || f.Source != "ingest:kubescape" || !strings.HasPrefix(f.IngestScope, prefix) {
		return nil, fmt.Errorf("not an exact Kubernetes posture identity")
	}
	cluster := strings.TrimPrefix(f.IngestScope, prefix)
	rid, _ := f.Evidence["resource_id"].(string)
	kind, _ := f.Evidence["kind"].(string)
	namespace, _ := f.Evidence["namespace"].(string)
	name, _ := f.Evidence["name"].(string)
	evidenceCluster, _ := f.Evidence["cluster"].(string)
	p := strings.Split(rid, "/")
	if cluster == "" || evidenceCluster != f.IngestScope || f.AssetKey != "k8s://"+f.IngestScope+"/"+rid || len(p) != 5 || p[3] != kind || p[2] != namespace || p[4] != name || p[1] == "" || kind == "" || name == "" || len(validation.IsDNS1123Subdomain(name)) != 0 || (namespace != "" && len(validation.IsDNS1123Label(namespace)) != 0) {
		return nil, fmt.Errorf("ambiguous or unsupported resource identity")
	}
	if (p[0] != "" && len(validation.IsDNS1123Subdomain(p[0])) != 0) || len(validation.IsDNS1035Label(p[1])) != 0 {
		return nil, fmt.Errorf("invalid API group/version")
	}
	if kind == "Secret" || kind == "ConfigMap" || kind == "Namespace" {
		return nil, fmt.Errorf("resource kind is not eligible for deletion resolution")
	}
	var matched *rest.Config
	for _, src := range sources {
		if src.Type != "kubernetes" || src.RemoteOnly {
			continue
		}
		configs := []*rest.Config{}
		if src.InCluster {
			rc, err := rest.InClusterConfig()
			if err != nil {
				return nil, fmt.Errorf("configured cluster unavailable")
			}
			configs = append(configs, rc)
		} else {
			contexts := src.Contexts
			if len(contexts) == 0 {
				contexts = []string{""}
			}
			for _, cx := range contexts {
				rules := clientcmd.NewDefaultClientConfigLoadingRules()
				if src.Kubeconfig != "" {
					rules.ExplicitPath = src.Kubeconfig
				}
				rc, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: cx}).ClientConfig()
				if err != nil {
					return nil, fmt.Errorf("configured cluster unavailable")
				}
				configs = append(configs, rc)
			}
		}
		for _, rc := range configs {
			mc, err := metadata.NewForConfig(rc)
			if err != nil {
				return nil, fmt.Errorf("cluster metadata client unavailable")
			}
			ns, err := mc.Resource(schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}).Get(ctx, "kube-system", metav1.GetOptions{})
			if err != nil {
				return nil, fmt.Errorf("cluster identity read failed")
			}
			if string(ns.UID) == cluster {
				if matched != nil {
					return nil, fmt.Errorf("ambiguous configured cluster binding")
				}
				matched = rc
			}
		}
	}
	if matched == nil {
		return nil, fmt.Errorf("no configured cluster matches scope")
	}
	dc, err := discovery.NewDiscoveryClientForConfig(matched)
	if err != nil {
		return nil, err
	}
	// Discover only this exact API group/version, not every cluster CRD.
	gv := p[1]
	if p[0] != "" {
		gv = p[0] + "/" + p[1]
	}
	path := "/api/" + gv
	if p[0] != "" {
		path = "/apis/" + gv
	}
	var resources metav1.APIResourceList
	if err := dc.RESTClient().Get().AbsPath(path).Do(ctx).Into(&resources); err != nil || resources.GroupVersion != gv {
		return nil, fmt.Errorf("API kind discovery failed")
	}
	var resource *metav1.APIResource
	for _, r := range resources.APIResources {
		if r.Kind == kind && !strings.Contains(r.Name, "/") {
			if resource != nil {
				return nil, fmt.Errorf("ambiguous API kind")
			}
			copy := r
			resource = &copy
		}
	}
	if resource == nil {
		return nil, fmt.Errorf("API kind is not currently served")
	}
	namespaced := resource.Namespaced
	if namespaced != (namespace != "") {
		return nil, fmt.Errorf("resource scope mismatch")
	}
	gvr := schema.GroupVersionResource{Group: p[0], Version: p[1], Resource: resource.Name}
	mc, err := metadata.NewForConfig(matched)
	if err != nil {
		return nil, err
	}
	if namespaced {
		if _, err := mc.Resource(schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}).Get(ctx, namespace, metav1.GetOptions{}); err != nil {
			return nil, fmt.Errorf("namespace existence not verified")
		}
	}
	var object metadata.ResourceInterface = mc.Resource(gvr)
	if namespaced {
		object = mc.Resource(gvr).Namespace(namespace)
	}
	_, err = object.Get(ctx, name, metav1.GetOptions{})
	if !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("exact resource deletion not verified")
	}
	status, ok := err.(apierrors.APIStatus)
	if !ok || status.Status().Details == nil || status.Status().Details.Name != name || status.Status().Details.Kind != gvr.Resource || status.Status().Details.Group != gvr.Group {
		return nil, fmt.Errorf("404 was not for the exact resource")
	}
	return map[string]any{"cluster_uid": cluster, "group": p[0], "version": p[1], "resource": gvr.Resource, "kind": kind, "namespace": namespace, "name": name, "http_status": 404}, nil
}
