package generate

import (
	"strings"
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	"github.com/kevinfinalboss/npadvisor/pkg/simulate"
)

func fqdnFlows(withDNS bool) []flow.Flow {
	pay := flow.Endpoint{Kind: flow.KindPod, Namespace: "shop", Workload: "pay", Labels: map[string]string{"app": "pay"}}
	dns := flow.Endpoint{Kind: flow.KindPod, Namespace: "kube-system", Workload: "coredns", Labels: map[string]string{"k8s-app": "kube-dns"}}
	api := flow.Endpoint{Kind: flow.KindExternal, IP: "203.0.113.10", Names: []string{"api.example.com"}}
	plain := flow.Endpoint{Kind: flow.KindExternal, IP: "203.0.113.99"}
	flows := []flow.Flow{
		{Src: pay, Dst: api, Port: 443, Protocol: "TCP"},
		{Src: pay, Dst: plain, Port: 443, Protocol: "TCP"},
	}
	if withDNS {
		flows = append(flows,
			flow.Flow{Src: pay, Dst: dns, Port: 53, Protocol: "UDP"},
			flow.Flow{Src: pay, Dst: dns, Port: 9153, Protocol: "TCP"})
	}
	return flows
}

func TestFQDNEgress(t *testing.T) {
	opts := DefaultOptions()
	opts.Cilium = true
	flows := fqdnFlows(true)
	res, err := Generate(flows, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Policies.Cilium) != 1 {
		t.Fatalf("got %d Cilium policies, want 1", len(res.Policies.Cilium))
	}
	b, err := policy.Marshal(res.Policies)
	if err != nil {
		t.Fatal(err)
	}
	k8s, cilium, _ := strings.Cut(string(b), "kind: CiliumNetworkPolicy")
	for _, want := range []string{"matchName: api.example.com", `matchPattern: '*'`, "k8s-app: kube-dns", "io.kubernetes.pod.namespace: kube-system"} {
		if !strings.Contains(cilium, want) {
			t.Errorf("Cilium policy lacks %q:\n%s", want, cilium)
		}
	}
	if strings.Contains(k8s, "203.0.113.10/32") || strings.Contains(k8s, "port: 53\n") {
		t.Errorf("the NetworkPolicy still has the named host or the DNS port:\n%s", k8s)
	}
	if !strings.Contains(k8s, "203.0.113.99/32") || !strings.Contains(k8s, "port: 9153") {
		t.Errorf("the NetworkPolicy lost unrelated egress:\n%s", k8s)
	}

	// The written YAML allows the traffic, also when the name moves to
	// another address, and has nothing the simulator can't evaluate.
	set, err := policy.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	flows[0].Dst.IP = "198.51.100.7"
	rep, err := simulate.Run(flows, set, simulate.Options{Cilium: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Blocked != 0 || len(rep.Warnings) != 0 {
		t.Errorf("blocked %d, warnings %v", rep.Blocked, rep.Warnings)
	}
}

// Without a DNS server to write the proxy rule for, toFQDNs would match
// nothing and block the traffic.
func TestFQDNWithoutDNSKeepsIPs(t *testing.T) {
	opts := DefaultOptions()
	opts.Cilium = true
	res, err := Generate(fqdnFlows(false), opts)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := policy.Marshal(res.Policies)
	if len(res.Policies.Cilium) != 0 || !strings.Contains(string(b), "203.0.113.10/32") {
		t.Errorf("want an ipBlock and no Cilium policy:\n%s", b)
	}
	if len(res.Warnings) == 0 {
		t.Error("no warning about the fallback")
	}
}

func TestFQDNOnlyOnCilium(t *testing.T) {
	res, err := Generate(fqdnFlows(true), DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Policies.Cilium) != 0 {
		t.Error("Cilium policy generated for a generic CNI")
	}
}
