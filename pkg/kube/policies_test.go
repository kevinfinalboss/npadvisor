package kube

import (
	"context"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestLivePolicies(t *testing.T) {
	kinds := map[schema.GroupVersionResource]string{
		{Group: adminGroup, Version: "v1beta1", Resource: "clusternetworkpolicies"}:  "ClusterNetworkPolicyList",
		{Group: adminGroup, Version: "v1alpha2", Resource: "clusternetworkpolicies"}: "ClusterNetworkPolicyList",
	}
	for _, r := range policyResources {
		kinds[r.gvr] = r.gvr.Resource + "List"
	}
	dyn := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), kinds)
	cnp := unstructured.Unstructured{Object: map[string]any{
		"apiVersion": adminGroup + "/v1alpha2",
		"kind":       "ClusterNetworkPolicy",
		"metadata":   map[string]any{"name": "deny"},
		"spec": map[string]any{
			"tier": "Admin", "priority": int64(1),
			"subject": map[string]any{"namespaces": map[string]any{}},
		},
		"status": map[string]any{"conditions": []any{}},
	}}
	dyn.PrependReactor("list", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		gvr := a.GetResource()
		switch {
		case gvr.Resource == "adminnetworkpolicies":
			return true, nil, apierrors.NewForbidden(gvr.GroupResource(), "", nil)
		case gvr.Version == "v1alpha2":
			return true, &unstructured.UnstructuredList{Items: []unstructured.Unstructured{cnp}}, nil
		case gvr.Resource == "networkpolicies":
			return true, &unstructured.UnstructuredList{}, nil
		default: // CRD not installed, or version not served
			return true, nil, apierrors.NewNotFound(gvr.GroupResource(), "")
		}
	})
	set, warnings, err := livePolicies(context.Background(), dyn)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Admin) != 1 || set.Admin[0].Name() != "ClusterNetworkPolicy/deny" {
		t.Errorf("admin policies = %+v", set.Admin)
	}
	if len(warnings) != 1 {
		t.Errorf("warnings = %q, want one for the forbidden kind", warnings)
	}
}
