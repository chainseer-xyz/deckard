package kubernetes

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

// A set covers one destination namespace. The key identifies the HTTPRoute's
// namespace and the Service name. An omitted to.name permits every Service.
type serviceGrants map[namespacedName]bool

// Cache each destination list, including failed reads, for this cluster and sync.
type namespaceGrants map[string]serviceGrants

func (cache namespaceGrants) permits(ctx context.Context, b *builder, c Cluster, routeNamespace, serviceNamespace, service string) bool {
	grants, loaded := cache[serviceNamespace]
	if !loaded {
		var err error
		grants, err = readServiceGrants(ctx, c.Dynamic, serviceNamespace)
		if err != nil {
			b.skip(fmt.Sprintf("cluster %s: ReferenceGrants in namespace %s skipped (%v)", c.Name, serviceNamespace, err))
		}
		cache[serviceNamespace] = grants
	}
	return grants[namespacedName{routeNamespace, service}] || grants[namespacedName{routeNamespace, ""}]
}

func referenceGrantGVR(version string) schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: httpRouteGVR.Group, Version: version, Resource: "referencegrants"}
}

func readServiceGrants(ctx context.Context, client dynamic.Interface, namespace string) (serviceGrants, error) {
	var listErr error
	for _, version := range []string{"v1", "v1beta1"} {
		grants := make(serviceGrants)
		firstPage := true
		err := paginate(func(o metav1.ListOptions) (string, error) {
			page, err := client.Resource(referenceGrantGVR(version)).Namespace(namespace).List(ctx, o)
			if err != nil {
				return "", err
			}
			firstPage = false
			for _, grant := range page.Items {
				if grant.GetNamespace() != namespace {
					return "", fmt.Errorf("unexpected namespace in ReferenceGrant list")
				}
				if err := grants.include(grant); err != nil {
					return "", fmt.Errorf("ReferenceGrant %s: %w", grant.GetName(), err)
				}
			}
			return page.GetContinue(), nil
		})
		if err == nil {
			return grants, nil
		}
		// Gateway API releases before ReferenceGrant graduated only serve
		// v1beta1. A failed page or access denial must never look like revocation.
		listErr = err
		if !firstPage || !apierrors.IsNotFound(err) {
			break
		}
	}
	return nil, listErr
}

func (g serviceGrants) include(grant unstructured.Unstructured) error {
	from, found, err := unstructured.NestedSlice(grant.Object, "spec", "from")
	if err != nil || !found || len(from) == 0 {
		return fmt.Errorf("invalid spec.from")
	}
	to, found, err := unstructured.NestedSlice(grant.Object, "spec", "to")
	if err != nil || !found || len(to) == 0 {
		return fmt.Errorf("invalid spec.to")
	}
	var routeNamespaces []string
	for _, item := range from {
		ref, _ := item.(map[string]any)
		group, hasGroup := ref["group"].(string)
		kind, _ := ref["kind"].(string)
		namespace, _ := ref["namespace"].(string)
		if !hasGroup || kind == "" || namespace == "" {
			return fmt.Errorf("invalid source reference in spec.from")
		}
		if group == httpRouteGVR.Group && kind == "HTTPRoute" {
			routeNamespaces = append(routeNamespaces, namespace)
		}
	}
	for _, item := range to {
		ref, _ := item.(map[string]any)
		group, hasGroup := ref["group"].(string)
		kind, _ := ref["kind"].(string)
		if !hasGroup || kind == "" {
			return fmt.Errorf("invalid target reference in spec.to")
		}
		if group != "" || kind != "Service" {
			continue
		}
		name := ""
		if raw, exists := ref["name"]; exists {
			var ok bool
			if name, ok = raw.(string); !ok || name == "" {
				return fmt.Errorf("invalid Service name in spec.to")
			}
		}
		for _, namespace := range routeNamespaces {
			g[namespacedName{namespace, name}] = true
		}
	}
	return nil
}
