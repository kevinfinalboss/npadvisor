package kube

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

var policyResources = []struct {
	gvr      schema.GroupVersionResource
	optional bool // CRDs that may not be installed
}{
	{gvr: schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}},
	{gvr: schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}, optional: true},
	{gvr: schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"}, optional: true},
}

// LivePolicies reads every NetworkPolicy, CiliumNetworkPolicy and
// CiliumClusterwideNetworkPolicy from the cluster. Missing Cilium CRDs are
// not an error.
func (c *Client) LivePolicies(ctx context.Context) (*policy.Set, error) {
	dyn, err := dynamic.NewForConfig(c.REST)
	if err != nil {
		return nil, err
	}
	out := &policy.Set{}
	for _, r := range policyResources {
		list, err := dyn.Resource(r.gvr).List(ctx, metav1.ListOptions{})
		if err != nil {
			if r.optional && apierrors.IsNotFound(err) {
				continue
			}
			return nil, fmt.Errorf("list %s: %w", r.gvr.Resource, err)
		}
		for _, item := range list.Items {
			// Drop server-side noise before decoding strictly.
			unstructuredClean(item.Object)
			b, err := json.Marshal(item.Object)
			if err != nil {
				return nil, err
			}
			set, err := policy.Parse(b)
			if err != nil {
				return nil, fmt.Errorf("%s %s/%s: %w", item.GetKind(), item.GetNamespace(), item.GetName(), err)
			}
			out.Add(set)
		}
	}
	return out, nil
}

// unstructuredClean removes status and managed fields, which strict
// decoding of NetworkPolicy does not need.
func unstructuredClean(obj map[string]any) {
	delete(obj, "status")
	if md, ok := obj["metadata"].(map[string]any); ok {
		delete(md, "managedFields")
	}
}
