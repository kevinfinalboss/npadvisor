package simulate

import (
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
)

func pod(ns, app string) flow.Endpoint {
	return flow.Endpoint{Kind: flow.KindPod, Namespace: ns, Workload: app, Labels: map[string]string{"app": app}}
}

func ext(ip string) flow.Endpoint { return flow.Endpoint{Kind: flow.KindExternal, IP: ip} }

func tcp(src, dst flow.Endpoint, port int32) flow.Flow {
	return flow.Flow{Src: src, Dst: dst, Port: port, Protocol: "TCP"}
}

func mustParse(t *testing.T, y string) []byte {
	t.Helper()
	return []byte(y)
}

func TestVerdicts(t *testing.T) {
	web, api, db := pod("shop", "web"), pod("shop", "api"), pod("shop", "db")
	prom := pod("monitoring", "prometheus")
	prom.NamespaceLabels = map[string]string{"team": "platform"}

	tests := []struct {
		name     string
		policies string
		flow     flow.Flow
		want     Verdict
	}{
		{
			name: "no policies allows everything",
			flow: tcp(web, api, 8080),
			want: Allowed,
		},
		{
			name: "default deny ingress blocks",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: deny, namespace: shop}
spec: {podSelector: {}}`,
			flow: tcp(web, api, 8080),
			want: BlockedByIngress,
		},
		{
			name: "ingress-only policy does not isolate egress",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: deny, namespace: shop}
spec: {podSelector: {matchLabels: {app: web}}}`,
			flow: tcp(web, api, 8080),
			want: Allowed,
		},
		{
			name: "egress policy implied by egress rules blocks other destinations",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web-egress, namespace: shop}
spec:
  podSelector: {matchLabels: {app: web}}
  egress:
  - to: [{podSelector: {matchLabels: {app: db}}}]`,
			flow: tcp(web, api, 8080),
			want: BlockedByEgress,
		},
		{
			name: "policies are additive: second policy allows",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: deny, namespace: shop}
spec: {podSelector: {}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: api-from-web, namespace: shop}
spec:
  podSelector: {matchLabels: {app: api}}
  ingress:
  - from: [{podSelector: {matchLabels: {app: web}}}]
    ports: [{port: 8080}]`,
			flow: tcp(web, api, 8080),
			want: Allowed,
		},
		{
			name: "wrong port is blocked",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: api-from-web, namespace: shop}
spec:
  podSelector: {matchLabels: {app: api}}
  ingress:
  - from: [{podSelector: {matchLabels: {app: web}}}]
    ports: [{port: 9090}]`,
			flow: tcp(web, api, 8080),
			want: BlockedByIngress,
		},
		{
			name: "protocol mismatch is blocked",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: api-from-web, namespace: shop}
spec:
  podSelector: {matchLabels: {app: api}}
  ingress:
  - ports: [{port: 8080, protocol: UDP}]`,
			flow: tcp(web, api, 8080),
			want: BlockedByIngress,
		},
		{
			name: "endPort range",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: range, namespace: shop}
spec:
  podSelector: {matchLabels: {app: api}}
  ingress:
  - ports: [{port: 8000, endPort: 8100}]`,
			flow: tcp(web, api, 8080),
			want: Allowed,
		},
		{
			name: "bare podSelector does not match other namespaces",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: api, namespace: shop}
spec:
  podSelector: {matchLabels: {app: api}}
  ingress:
  - from: [{podSelector: {matchLabels: {app: prometheus}}}]`,
			flow: tcp(prom, api, 9090),
			want: BlockedByIngress,
		},
		{
			name: "namespaceSelector by custom label",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: api, namespace: shop}
spec:
  podSelector: {matchLabels: {app: api}}
  ingress:
  - from: [{namespaceSelector: {matchLabels: {team: platform}}}]`,
			flow: tcp(prom, api, 9090),
			want: Allowed,
		},
		{
			name: "namespaceSelector AND podSelector in the same peer",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: api, namespace: shop}
spec:
  podSelector: {matchLabels: {app: api}}
  ingress:
  - from:
    - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
      podSelector: {matchLabels: {app: grafana}}`,
			flow: tcp(prom, api, 9090),
			want: BlockedByIngress,
		},
		{
			name: "ipBlock with except",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web-egress, namespace: shop}
spec:
  podSelector: {matchLabels: {app: web}}
  policyTypes: [Egress]
  egress:
  - to: [{ipBlock: {cidr: 203.0.113.0/24, except: [203.0.113.128/25]}}]`,
			flow: tcp(web, ext("203.0.113.200"), 443),
			want: BlockedByEgress,
		},
		{
			name: "ipBlock allows external",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web-egress, namespace: shop}
spec:
  podSelector: {matchLabels: {app: web}}
  policyTypes: [Egress]
  egress:
  - to: [{ipBlock: {cidr: 203.0.113.0/24}}]
    ports: [{port: 443}]`,
			flow: tcp(web, ext("203.0.113.10"), 443),
			want: Allowed,
		},
		{
			name: "podSelector never matches external peers",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  podSelector: {matchLabels: {app: web}}
  ingress:
  - from: [{namespaceSelector: {}}]`,
			flow: tcp(ext("192.0.2.1"), web, 80),
			want: BlockedByIngress,
		},
		{
			name: "egress allowed but ingress blocked",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  podSelector: {matchLabels: {app: web}}
  policyTypes: [Egress]
  egress: [{}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: db, namespace: shop}
spec:
  podSelector: {matchLabels: {app: db}}
  ingress:
  - from: [{podSelector: {matchLabels: {app: api}}}]`,
			flow: tcp(web, db, 5432),
			want: BlockedByIngress,
		},
		{
			name: "policy in another namespace does not apply",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: deny, namespace: other}
spec: {podSelector: {}}`,
			flow: tcp(web, api, 8080),
			want: Allowed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pols, err := policy.Parse(mustParse(t, tt.policies))
			if err != nil {
				t.Fatal(err)
			}
			rep, err := Run([]flow.Flow{tt.flow}, pols, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if got := rep.Results[0].Verdict; got != tt.want {
				t.Fatalf("verdict = %s, want %s (result %+v)", got, tt.want, rep.Results[0])
			}
		})
	}
}

func TestNamedPorts(t *testing.T) {
	web, api := pod("shop", "web"), pod("shop", "api")
	api.NamedPorts = map[string]int32{"http": 8080}
	pols, err := policy.Parse([]byte(`
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: api, namespace: shop}
spec:
  podSelector: {matchLabels: {app: api}}
  ingress:
  - ports: [{port: http}]`))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Run([]flow.Flow{tcp(web, api, 8080), tcp(web, api, 9090)}, pols, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].Verdict != Allowed || rep.Results[1].Verdict != BlockedByIngress {
		t.Fatalf("unexpected verdicts: %s, %s", rep.Results[0].Verdict, rep.Results[1].Verdict)
	}

	// Without named-port info the simulator must not guess, and must say so.
	api.NamedPorts = nil
	rep, err = Run([]flow.Flow{tcp(web, api, 8080)}, pols, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].Verdict != BlockedByIngress || len(rep.Warnings) == 0 {
		t.Fatalf("want blocked with a warning, got %s, warnings %v", rep.Results[0].Verdict, rep.Warnings)
	}
}
