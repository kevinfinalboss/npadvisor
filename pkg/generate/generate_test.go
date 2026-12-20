package generate

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	"github.com/kevinfinalboss/npadvisor/pkg/simulate"
	networkingv1 "k8s.io/api/networking/v1"
)

func TestSelectorLabels(t *testing.T) {
	tests := []struct {
		in, want map[string]string
	}{
		{
			in:   map[string]string{"app.kubernetes.io/name": "api", "app.kubernetes.io/instance": "prod", "pod-template-hash": "x"},
			want: map[string]string{"app.kubernetes.io/name": "api", "app.kubernetes.io/instance": "prod"},
		},
		{
			in:   map[string]string{"app": "redis", "controller-revision-hash": "abc", "statefulset.kubernetes.io/pod-name": "redis-0"},
			want: map[string]string{"app": "redis"},
		},
		{
			in:   map[string]string{"tier": "backend", "pod-template-hash": "x"},
			want: map[string]string{"tier": "backend"},
		},
		{
			in:   map[string]string{"pod-template-hash": "x"},
			want: map[string]string{},
		},
	}
	for _, tt := range tests {
		if got := SelectorLabels(tt.in); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("SelectorLabels(%v) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

// The core guarantee: generated policies allow every observed flow.
func TestGeneratedPoliciesAllowObservedTraffic(t *testing.T) {
	rec, err := flow.Load("../../examples/boutique/flows.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Generate(rec.Flows, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	// Round-trip through YAML so we test what users would apply.
	b, err := policy.Marshal(res.Policies)
	if err != nil {
		t.Fatal(err)
	}
	pols, err := policy.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if pols.Len() != res.Policies.Len() {
		t.Fatalf("round-trip lost policies: %d -> %d", res.Policies.Len(), pols.Len())
	}
	rep, err := simulate.Run(rec.Flows, pols, simulate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		if r.Blocked() {
			t.Errorf("generated policies block observed flow %s (%s by %v)", r.Flow, r.Verdict, r.Isolating)
		}
	}
}

// And the counterpart: traffic that was never observed gets blocked.
func TestGeneratedPoliciesBlockUnobservedTraffic(t *testing.T) {
	rec, err := flow.Load("../../examples/boutique/flows.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Generate(rec.Flows, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	var frontend, redis flow.Endpoint
	for _, f := range rec.Flows {
		if f.Src.Workload == "frontend" {
			frontend = f.Src
		}
		if f.Dst.Workload == "redis-cart" {
			redis = f.Dst
		}
	}
	unobserved := []flow.Flow{
		{Src: frontend, Dst: redis, Port: 6379, Protocol: "TCP"},                                                // skip the cart service
		{Src: frontend, Dst: flow.Endpoint{Kind: flow.KindExternal, IP: "1.1.1.1"}, Port: 443, Protocol: "TCP"}, // exfiltration
	}
	rep, err := simulate.Run(unobserved, res.Policies, simulate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		if !r.Blocked() {
			t.Errorf("unobserved flow %s should be blocked", r.Flow)
		}
	}
}

func TestSystemNamespacesExcludedByDefault(t *testing.T) {
	rec, err := flow.Load("../../examples/boutique/flows.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Generate(rec.Flows, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range res.Policies.Kubernetes {
		if p.Namespace == "kube-system" {
			t.Fatalf("generated policy %s in kube-system", p.Name)
		}
	}
	opts := DefaultOptions()
	opts.Namespaces = []string{"kube-system"}
	res, err = Generate(rec.Flows, opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Policies.Len() == 0 {
		t.Fatal("explicit --namespace kube-system should generate policies")
	}
}

func TestDeterministicOutput(t *testing.T) {
	rec, err := flow.Load("../../examples/boutique/flows.json")
	if err != nil {
		t.Fatal(err)
	}
	var first []byte
	for i := 0; i < 5; i++ {
		res, err := Generate(rec.Flows, DefaultOptions())
		if err != nil {
			t.Fatal(err)
		}
		b, err := policy.Marshal(res.Policies)
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = b
		} else if string(b) != string(first) {
			t.Fatal("output differs between runs; generated YAML must be stable for GitOps diffs")
		}
	}
}

func TestExternalPrefixGrouping(t *testing.T) {
	src := flow.Endpoint{Kind: flow.KindPod, Namespace: "a", Workload: "w", Labels: map[string]string{"app": "w"}}
	flows := []flow.Flow{
		{Src: src, Dst: flow.Endpoint{Kind: flow.KindExternal, IP: "203.0.113.10"}, Port: 443, Protocol: "TCP"},
		{Src: src, Dst: flow.Endpoint{Kind: flow.KindExternal, IP: "203.0.113.99"}, Port: 443, Protocol: "TCP"},
	}
	opts := DefaultOptions()
	opts.DefaultDeny = false
	opts.ExternalPrefixLen = 24
	res, err := Generate(flows, opts)
	if err != nil {
		t.Fatal(err)
	}
	eg := res.Policies.Kubernetes[0].Spec.Egress
	if len(eg) != 1 || len(eg[0].To) != 1 || eg[0].To[0].IPBlock.CIDR != "203.0.113.0/24" {
		t.Fatalf("want a single 203.0.113.0/24 peer, got %+v", eg)
	}
}

func TestCiliumModeEntities(t *testing.T) {
	web := flow.Endpoint{Kind: flow.KindPod, Namespace: "homepage", Workload: "homepage", Labels: map[string]string{"app": "homepage"}}
	gw := flow.Endpoint{Kind: flow.KindExternal, IP: "10.42.1.10", Entities: []string{"ingress"}}
	apiserver := flow.Endpoint{Kind: flow.KindExternal, IP: "192.168.15.10", Entities: []string{"kube-apiserver", "remote-node"}}
	node := flow.Endpoint{Kind: flow.KindExternal, IP: "192.168.15.11", Entities: []string{"remote-node"}}
	flows := []flow.Flow{
		{Src: gw, Dst: web, Port: 3000, Protocol: "TCP"},
		{Src: web, Dst: apiserver, Port: 6443, Protocol: "TCP"},
		{Src: web, Dst: node, Port: 10250, Protocol: "TCP"},
	}

	opts := DefaultOptions()
	opts.Cilium = true
	res, err := Generate(flows, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Policies.Cilium) != 1 {
		t.Fatalf("want one companion CiliumNetworkPolicy, got %d", len(res.Policies.Cilium))
	}
	cnp := res.Policies.Cilium[0]
	if cnp.Metadata.Name != "homepage-npadvisor-entities" || len(cnp.Spec.Ingress) != 1 || len(cnp.Spec.Egress) != 2 {
		t.Fatalf("unexpected CNP: %+v", cnp.Spec)
	}
	for _, np := range res.Policies.Kubernetes {
		for _, r := range np.Spec.Egress {
			for _, p := range r.To {
				if p.IPBlock != nil {
					t.Fatalf("entity peers must not become ipBlocks in Cilium mode: %+v", p.IPBlock)
				}
			}
		}
	}

	// The output must hold up under Cilium semantics, after a YAML round trip.
	b, err := policy.Marshal(res.Policies)
	if err != nil {
		t.Fatal(err)
	}
	pols, err := policy.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := simulate.Run(flows, pols, simulate.Options{Cilium: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rep.Results {
		if r.Blocked() {
			t.Errorf("Cilium-mode policies block %s (%s by %v)", r.Flow, r.Verdict, r.Isolating)
		}
	}

	// And the same flows with generic policies are blocked on Cilium: this is
	// exactly the trap Cilium mode avoids.
	opts.Cilium = false
	generic, err := Generate(flows, opts)
	if err != nil {
		t.Fatal(err)
	}
	rep, err = simulate.Run(flows, generic.Policies, simulate.Options{Cilium: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Blocked != len(flows) {
		t.Fatalf("generic ipBlocks should all be blocked on Cilium, got %d/%d blocked", rep.Blocked, len(flows))
	}
}

func TestCollapseManyPublicPeers(t *testing.T) {
	src := flow.Endpoint{Kind: flow.KindPod, Namespace: "streaming", Workload: "qbittorrent", Labels: map[string]string{"app": "qbittorrent"}}
	var flows []flow.Flow
	for i := 0; i < 20; i++ {
		flows = append(flows, flow.Flow{
			Src:      src,
			Dst:      flow.Endpoint{Kind: flow.KindExternal, IP: fmt.Sprintf("203.0.113.%d", i+1)},
			Port:     int32(6881 + i*100),
			Protocol: "UDP",
		})
	}
	// A private peer is kept as is.
	flows = append(flows, flow.Flow{Src: src, Dst: flow.Endpoint{Kind: flow.KindExternal, IP: "192.168.15.4"}, Port: 80, Protocol: "TCP"})

	opts := DefaultOptions()
	opts.DefaultDeny = false
	res, err := Generate(flows, opts)
	if err != nil {
		t.Fatal(err)
	}
	eg := res.Policies.Kubernetes[0].Spec.Egress
	if len(eg) != 2 {
		t.Fatalf("want internet rule + private rule, got %d rules: %+v", len(eg), eg)
	}
	var internet *networkingv1.NetworkPolicyEgressRule
	for i := range eg {
		if eg[i].To[0].IPBlock.CIDR == "0.0.0.0/0" {
			internet = &eg[i]
		}
	}
	if internet == nil || len(internet.To[0].IPBlock.Except) == 0 {
		t.Fatalf("no internet block with private exceptions: %+v", eg)
	}
	if len(internet.Ports) != 1 || internet.Ports[0].Port != nil || *internet.Ports[0].Protocol != "UDP" {
		t.Fatalf("20 random UDP ports should collapse to all-UDP, got %+v", internet.Ports)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("collapsing should warn")
	}
	rep, err := simulate.Run(flows, res.Policies, simulate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Blocked != 0 {
		t.Fatalf("collapsed policy blocks %d observed flows", rep.Blocked)
	}
}
