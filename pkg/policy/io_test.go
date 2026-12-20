package policy

import "testing"

func TestParseMixedDocuments(t *testing.T) {
	in := `
apiVersion: v1
kind: ConfigMap
metadata: {name: ignored}
---
# comment-only document
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: a}
spec: {podSelector: {}}
---
apiVersion: v1
kind: List
items:
- apiVersion: networking.k8s.io/v1
  kind: NetworkPolicy
  metadata: {name: b, namespace: shop}
  spec: {podSelector: {}}
- apiVersion: v1
  kind: Service
  metadata: {name: ignored}
`
	pols, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(pols) != 2 {
		t.Fatalf("got %d policies, want 2", len(pols))
	}
	if pols[0].Namespace != "default" {
		t.Errorf("policy without namespace should default to \"default\", got %q", pols[0].Namespace)
	}
	if pols[1].Namespace != "shop" || pols[1].Name != "b" {
		t.Errorf("unexpected second policy %s/%s", pols[1].Namespace, pols[1].Name)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	// A typo like "podSelctor" silently selects every pod if ignored.
	_, err := Parse([]byte(`
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: a}
spec: {podSelctor: {matchLabels: {app: x}}}`))
	if err == nil {
		t.Fatal("expected an error for unknown field")
	}
}
