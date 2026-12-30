package diff

import (
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	"github.com/kevinfinalboss/npadvisor/pkg/simulate"
)

func pod(ns, app string) flow.Endpoint {
	return flow.Endpoint{Kind: flow.KindPod, Namespace: ns, Workload: app, Labels: map[string]string{"app": app}}
}

func tcp(src, dst flow.Endpoint, port int32) flow.Flow {
	return flow.Flow{Src: src, Dst: dst, Port: port, Protocol: "TCP"}
}

func findings(rep *Report, kind Kind) []Finding {
	var out []Finding
	for _, f := range rep.Findings {
		if f.Kind == kind {
			out = append(out, f)
		}
	}
	return out
}

func mustParse(t *testing.T, y string) *policy.Set {
	t.Helper()
	s, err := policy.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDiff(t *testing.T) {
	web, api, db, worker := pod("shop", "web"), pod("shop", "api"), pod("shop", "db"), pod("shop", "worker")
	flows := []flow.Flow{
		tcp(web, api, 8080),
		tcp(api, db, 5432),
		tcp(worker, db, 5432), // blocked: db only lets api in
		tcp(web, flow.Endpoint{Kind: flow.KindExternal, IP: "1.1.1.1"}, 443),
	}
	pols := mustParse(t, `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: db, namespace: shop}
spec:
  podSelector: {matchLabels: {app: db}}
  ingress:
  - from: [{podSelector: {matchLabels: {app: api}}}]
    ports: [{port: 5432}]
  - from: [{podSelector: {matchLabels: {app: backup}}}]   # never used
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: api, namespace: shop}
spec:
  podSelector: {matchLabels: {app: api}}
  ingress:
  - from: [{namespaceSelector: {}}]                      # broad: whole cluster
`)
	rep, err := Run(flows, pols, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}

	blocked := findings(rep, BlockedTraffic)
	if len(blocked) != 1 || blocked[0].Severity != High || blocked[0].Subject != tcp(worker, db, 5432).String() {
		t.Fatalf("blocked findings: %+v", blocked)
	}
	if u := findings(rep, UnusedRule); len(u) != 1 || u[0].Subject != "shop/db (ingress rule 2)" {
		t.Fatalf("unused findings: %+v", u)
	}
	if b := findings(rep, BroadRule); len(b) != 1 || b[0].Subject != "shop/api (ingress rule 1)" {
		t.Fatalf("broad findings: %+v", b)
	}
	open := map[string]bool{}
	for _, f := range findings(rep, UnprotectedWorkload) {
		open[f.Subject] = true
	}
	for _, w := range []string{"shop/web", "shop/worker", "shop/api", "shop/db"} {
		if !open[w] {
			t.Errorf("%s should be reported as unprotected (in at least one direction)", w)
		}
	}
	if rep.Findings[0].Severity != High {
		t.Error("findings should be sorted by severity")
	}

	// The fix allows the blocked flow, only on the ingress of db.
	if rep.Fixes.Len() != 1 || rep.BlockedAfterFixes != 0 {
		t.Fatalf("want 1 fix leaving 0 blocked, got %d fixes, %d blocked", rep.Fixes.Len(), rep.BlockedAfterFixes)
	}
	fix := rep.Fixes.Kubernetes[0]
	if fix.Name != "db-npadvisor-fix" || len(fix.Spec.PolicyTypes) != 1 || fix.Spec.PolicyTypes[0] != "Ingress" {
		t.Fatalf("fix must be ingress-only on db: %+v", fix)
	}
}

// A fix must never isolate a direction that was open: worker's egress is
// not isolated today, so an egress-blocked flow elsewhere must not produce an
// egress policy for an unrelated workload, and an ingress fix must not
// declare Egress.
func TestFixesDoNotIsolateNewDirections(t *testing.T) {
	a, b := pod("ns", "a"), pod("ns", "b")
	other := flow.Endpoint{Kind: flow.KindExternal, IP: "8.8.8.8"}
	flows := []flow.Flow{tcp(a, b, 80), tcp(b, other, 53)}
	pols := mustParse(t, `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: deny-b, namespace: ns}
spec:
  podSelector: {matchLabels: {app: b}}
  policyTypes: [Ingress]
`)
	rep, err := Run(flows, pols, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	combined := &policy.Set{}
	combined.Add(pols)
	combined.Add(rep.Fixes)
	after, err := simulate.Run(flows, combined, simulate.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if after.Blocked != 0 {
		t.Fatalf("fixes leave %d flows blocked", after.Blocked)
	}
	for _, w := range after.Workloads {
		if w.Egress {
			t.Fatalf("a fix isolated the egress of %s", w.Workload)
		}
	}
}

func TestCiliumEmptyRuleAndUnobservable(t *testing.T) {
	vw := pod("vaultwarden", "vaultwarden")
	gw := flow.Endpoint{Kind: flow.KindExternal, IP: "10.42.1.10", Entities: []string{"ingress"}}
	flows := []flow.Flow{tcp(gw, vw, 8080)}
	pols := mustParse(t, `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: vaultwarden, namespace: vaultwarden}
spec:
  endpointSelector: {matchLabels: {app: vaultwarden}}
  egress: [{}]
  ingress:
  - fromEntities: [host]
  - fromEntities: [ingress]
    toPorts: [{ports: [{port: "8080", protocol: TCP}]}]
`)
	opts := DefaultOptions()
	opts.Simulate.Cilium = true
	rep, err := Run(flows, pols, opts)
	if err != nil {
		t.Fatal(err)
	}
	if e := findings(rep, EmptyRule); len(e) != 1 || e[0].Subject != "vaultwarden/vaultwarden (egress rule 1)" {
		t.Fatalf("empty-rule findings: %+v", e)
	}
	// fromEntities: [host] is never recorded, so it must not be "unused".
	if u := findings(rep, UnusedRule); len(u) != 0 {
		t.Fatalf("host-only rule reported as unused: %+v", u)
	}
	if len(findings(rep, BlockedTraffic)) != 0 {
		t.Fatal("gateway traffic is allowed by the second ingress rule")
	}
}

func TestParseSeverity(t *testing.T) {
	for _, v := range []string{"info", "low", "MEDIUM", "high"} {
		if _, err := ParseSeverity(v); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	if _, err := ParseSeverity("critical"); err == nil {
		t.Error("critical should not parse")
	}
}

func TestAdminTierBlocksAreNotFixable(t *testing.T) {
	set, err := policy.Parse([]byte(`
apiVersion: policy.networking.k8s.io/v1alpha2
kind: ClusterNetworkPolicy
metadata: {name: deny}
spec:
  tier: Admin
  priority: 1
  subject: {namespaces: {}}
  ingress: [{action: Deny, from: [{namespaces: {}}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Run([]flow.Flow{tcp(pod("shop", "api"), pod("shop", "web"), 80)}, set, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(findings(rep, BlockedTraffic)) != 1 || rep.Fixes.Len() != 0 {
		t.Errorf("want one blocked flow and no useless fix, got %+v and %d fixes", rep.Findings, rep.Fixes.Len())
	}
}

func TestCoverageFindings(t *testing.T) {
	opts := DefaultOptions()
	opts.Workloads = []flow.Workload{
		{Namespace: "shop", Name: "weekly", Kind: "CronJob", Schedule: "0 3 * * 0"},
		{Namespace: "shop", Name: "idle", Kind: "Deployment"},
	}
	f := tcp(pod("shop", "api"), pod("shop", "web"), 80)
	f.Count = 1
	rep, err := Run([]flow.Flow{f}, &policy.Set{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	for kind, sev := range map[Kind]Severity{MissedCronJob: Low, SilentWorkload: Info, RareTraffic: Info} {
		if got := findings(rep, kind); len(got) != 1 || got[0].Severity != sev {
			t.Errorf("%s = %+v, want one at %s", kind, got, sev)
		}
	}
}
