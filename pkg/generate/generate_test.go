package generate

import (
	"reflect"
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	"github.com/kevinfinalboss/npadvisor/pkg/simulate"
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
	if len(pols) != len(res.Policies) {
		t.Fatalf("round-trip lost policies: %d -> %d", len(res.Policies), len(pols))
	}
	rep, err := simulate.Run(rec.Flows, pols)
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
	rep, err := simulate.Run(unobserved, res.Policies)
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
	for _, p := range res.Policies {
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
	if len(res.Policies) == 0 {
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
	eg := res.Policies[0].Spec.Egress
	if len(eg) != 1 || len(eg[0].To) != 1 || eg[0].To[0].IPBlock.CIDR != "203.0.113.0/24" {
		t.Fatalf("want a single 203.0.113.0/24 peer, got %+v", eg)
	}
}
