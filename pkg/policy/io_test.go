package policy

import (
	"strings"
	"testing"
)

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
	set, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	pols := set.Kubernetes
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

func TestParseErrorSaysWhichDocument(t *testing.T) {
	_, err := Parse([]byte("# ok\nkind: Foo\n---\nkind: Bar\n---\nfoo: [\n"))
	if err == nil || !strings.Contains(err.Error(), "starts at line 5") {
		t.Errorf("err = %v, want it to point at line 5", err)
	}
}

func TestParseCilium(t *testing.T) {
	set, err := Parse([]byte(`
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: a, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: a}}
  ingress: []
---
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata: {name: b}
specs:
- endpointSelector: {}
  egress:
  - toFQDNs: [{matchName: example.com}]
    toPorts: [{ports: [{port: "53"}], rules: {dns: [{matchPattern: "*"}]}}]
  - toServices: [{k8sService: {serviceName: x}}]
- endpointSelector: {}
  ingressDeny:
  - fromEntities: [world]
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Cilium) != 2 {
		t.Fatalf("got %d cilium policies", len(set.Cilium))
	}
	a, b := set.Cilium[0], set.Cilium[1]
	// An empty but present section still enables default deny in Cilium.
	if !a.Spec.HasIngress || a.Spec.HasEgress {
		t.Errorf("a: HasIngress=%v HasEgress=%v, want true/false", a.Spec.HasIngress, a.Spec.HasEgress)
	}
	if !b.Clusterwide() || b.Name() != "b" || len(b.Rules()) != 2 {
		t.Errorf("b: clusterwide=%v name=%q rules=%d", b.Clusterwide(), b.Name(), len(b.Rules()))
	}
	if !b.Specs[0].HasEgress || !b.Specs[1].HasIngress {
		t.Error("presence not tracked per spec")
	}
	if u := b.Unsupported(); len(u) != 1 || u[0] != "toServices" {
		t.Errorf("unsupported = %v, want [toServices]", u)
	}

	// Round trip keeps the data the simulator needs.
	out, err := Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if again.Len() != 2 || !again.Cilium[1].Clusterwide() {
		t.Fatalf("round trip lost data: %s", out)
	}
}

func TestCiliumWithoutSpecIsRejected(t *testing.T) {
	_, err := Parse([]byte(`
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: a}`))
	if err == nil {
		t.Fatal("expected an error for a policy without spec/specs")
	}
}
