package kube

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

const adminGroup = "policy.networking.k8s.io"

// clusterNetworkPolicyVersions, newest first. A cluster serves the same
// objects in every version it has, so only the first one found is read.
var clusterNetworkPolicyVersions = []string{"v1beta1", "v1alpha2"}

var policyResources = []struct {
	gvr      schema.GroupVersionResource
	optional bool // CRDs that may not be installed
	// lenient skips the kind with a warning when RBAC forbids listing it.
	// The API server answers "forbidden" even if the CRD doesn't exist.
	lenient bool
}{
	{gvr: schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}},
	{gvr: schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}, optional: true},
	{gvr: schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"}, optional: true},
	{gvr: schema.GroupVersionResource{Group: adminGroup, Version: "v1alpha1", Resource: "adminnetworkpolicies"}, optional: true, lenient: true},
	{gvr: schema.GroupVersionResource{Group: adminGroup, Version: "v1alpha1", Resource: "baselineadminnetworkpolicies"}, optional: true, lenient: true},
}

// LivePolicies reads every NetworkPolicy, Cilium policy and cluster admin
// policy from the cluster. Missing CRDs are not an error. The warnings name
// the kinds that exist, or may exist, but couldn't be read.
func (c *Client) LivePolicies(ctx context.Context) (*policy.Set, []string, error) {
	dyn, err := dynamic.NewForConfig(c.REST)
	if err != nil {
		return nil, nil, err
	}
	return livePolicies(ctx, dyn)
}

func livePolicies(ctx context.Context, dyn dynamic.Interface) (*policy.Set, []string, error) {
	out := &policy.Set{}
	var warnings []string
	for _, r := range policyResources {
		list, err := dyn.Resource(r.gvr).List(ctx, metav1.ListOptions{})
		if err != nil {
			if r.optional && apierrors.IsNotFound(err) {
				continue
			}
			if r.lenient && apierrors.IsForbidden(err) {
				warnings = append(warnings, forbidden(r.gvr))
				continue
			}
			return nil, nil, fmt.Errorf("list %s: %w", r.gvr.Resource, err)
		}
		if err := addItems(out, list); err != nil {
			return nil, nil, err
		}
	}
	for _, v := range clusterNetworkPolicyVersions {
		gvr := schema.GroupVersionResource{Group: adminGroup, Version: v, Resource: "clusternetworkpolicies"}
		list, err := dyn.Resource(gvr).List(ctx, metav1.ListOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if apierrors.IsForbidden(err) {
			warnings = append(warnings, forbidden(gvr))
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("list %s: %w", gvr.Resource, err)
		}
		if err := addItems(out, list); err != nil {
			return nil, nil, err
		}
		break
	}
	return out, warnings, nil
}

func forbidden(gvr schema.GroupVersionResource) string {
	return fmt.Sprintf("not allowed to list %s.%s: if the cluster has any, results don't account for them", gvr.Resource, gvr.Group)
}

func addItems(out *policy.Set, list *unstructured.UnstructuredList) error {
	for _, item := range list.Items {
		// Drop server-side noise before decoding strictly.
		unstructuredClean(item.Object)
		b, err := json.Marshal(item.Object)
		if err != nil {
			return err
		}
		set, err := policy.Parse(b)
		if err != nil {
			return fmt.Errorf("%s %s/%s: %w", item.GetKind(), item.GetNamespace(), item.GetName(), err)
		}
		out.Add(set)
	}
	return nil
}

// unstructuredClean removes status and managed fields, which strict
// decoding of NetworkPolicy does not need.
func unstructuredClean(obj map[string]any) {
	delete(obj, "status")
	if md, ok := obj["metadata"].(map[string]any); ok {
		delete(md, "managedFields")
	}
}
