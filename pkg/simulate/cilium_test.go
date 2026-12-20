package simulate

import (
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
)

func entity(ip string, entities ...string) flow.Endpoint {
	return flow.Endpoint{Kind: flow.KindExternal, IP: ip, Entities: entities}
}

func udp(src, dst flow.Endpoint, port int32) flow.Flow {
	return flow.Flow{Src: src, Dst: dst, Port: port, Protocol: "UDP"}
}

func TestCiliumSemantics(t *testing.T) {
	web, api := pod("shop", "web"), pod("shop", "api")
	dns := flow.Endpoint{Kind: flow.KindPod, Namespace: "kube-system", Workload: "coredns", Labels: map[string]string{"k8s-app": "kube-dns"}}
	gw := entity("10.42.1.10", "ingress")
	apiserver := entity("192.168.15.10", "kube-apiserver", "remote-node")
	internet := ext("203.0.113.10")

	tests := []struct {
		name     string
		policies string
		flow     flow.Flow
		want     Verdict
	}{
		{
			name: "k8s ipBlock never matches the ingress identity on Cilium",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  podSelector: {matchLabels: {app: web}}
  ingress:
  - from: [{ipBlock: {cidr: 10.42.0.0/16}}]`,
			flow: tcp(gw, web, 3000),
			want: BlockedByIngress,
		},
		{
			name: "k8s ipBlock never matches the apiserver on Cilium",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  podSelector: {matchLabels: {app: web}}
  policyTypes: [Egress]
  egress:
  - to: [{ipBlock: {cidr: 192.168.15.10/32}}]`,
			flow: tcp(web, apiserver, 6443),
			want: BlockedByEgress,
		},
		{
			name: "k8s ipBlock still matches world",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  podSelector: {matchLabels: {app: web}}
  policyTypes: [Egress]
  egress:
  - to: [{ipBlock: {cidr: 0.0.0.0/0}}]`,
			flow: tcp(web, internet, 443),
			want: Allowed,
		},
		{
			name: "fromEntities ingress allows gateway traffic",
			policies: `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: web}}
  ingress:
  - fromEntities: [host, ingress]
    toPorts: [{ports: [{port: "3000", protocol: TCP}]}]`,
			flow: tcp(gw, web, 3000),
			want: Allowed,
		},
		{
			name: "toEntities kube-apiserver",
			policies: `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: web}}
  egress:
  - toEntities: [kube-apiserver]
    toPorts: [{ports: [{port: "6443"}]}]`,
			flow: tcp(web, apiserver, 6443),
			want: Allowed,
		},
		{
			name: "empty rule {} only enables default deny",
			policies: `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: web}}
  egress: [{}]`,
			flow: udp(web, dns, 53),
			want: BlockedByEgress,
		},
		{
			name: "fromEndpoints without namespace is limited to the policy namespace",
			policies: `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: dns, namespace: kube-system}
spec:
  endpointSelector: {matchLabels: {k8s-app: kube-dns}}
  ingress:
  - fromEndpoints: [{}]`,
			flow: udp(web, dns, 53),
			want: BlockedByIngress,
		},
		{
			name: "toEndpoints with k8s: prefixed namespace label and port ANY",
			policies: `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: web}}
  egress:
  - toEndpoints: [{matchLabels: {k8s-app: kube-dns, "k8s:io.kubernetes.pod.namespace": kube-system}}]
    toPorts: [{ports: [{port: "53", protocol: ANY}]}]`,
			flow: udp(web, dns, 53),
			want: Allowed,
		},
		{
			name: "toCIDRSet except excludes private ranges",
			policies: `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: web}}
  egress:
  - toCIDRSet: [{cidr: 0.0.0.0/0, except: [192.168.0.0/16]}]`,
			flow: tcp(web, ext("192.168.15.50"), 80),
			want: BlockedByEgress,
		},
		{
			name: "toCIDR does not match pods",
			policies: `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: web}}
  egress:
  - toCIDR: [0.0.0.0/0]`,
			flow: tcp(web, api, 8080),
			want: BlockedByEgress,
		},
		{
			name: "L4-only rule allows any peer on that port",
			policies: `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: api, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: api}}
  ingress:
  - toPorts: [{ports: [{port: "8080", protocol: TCP}]}]`,
			flow: tcp(web, api, 8080),
			want: Allowed,
		},
		{
			name: "deny rule wins over a k8s allow",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-all, namespace: shop}
spec:
  podSelector: {}
  ingress: [{}]
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: deny-web, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: api}}
  ingressDeny:
  - fromEndpoints: [{matchLabels: {app: web}}]`,
			flow: tcp(web, api, 8080),
			want: BlockedByIngress,
		},
		{
			name: "k8s and cilium policies are additive",
			policies: `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: deny, namespace: shop}
spec: {podSelector: {}, policyTypes: [Ingress, Egress]}
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: web}}
  ingress:
  - fromEntities: [ingress]`,
			flow: tcp(gw, web, 3000),
			want: Allowed,
		},
		{
			name: "clusterwide policy selects pods in every namespace",
			policies: `
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata: {name: lockdown}
spec:
  endpointSelector: {}
  egress:
  - toEntities: [cluster]`,
			flow: tcp(web, internet, 443),
			want: BlockedByEgress,
		},
		{
			name: "enableDefaultDeny false keeps the endpoint open",
			policies: `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: web}}
  enableDefaultDeny: {egress: false}
  egress:
  - toEntities: [kube-apiserver]`,
			flow: tcp(web, internet, 443),
			want: Allowed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pols, err := policy.Parse([]byte(tt.policies))
			if err != nil {
				t.Fatal(err)
			}
			rep, err := Run([]flow.Flow{tt.flow}, pols, Options{Cilium: true})
			if err != nil {
				t.Fatal(err)
			}
			if got := rep.Results[0].Verdict; got != tt.want {
				t.Fatalf("verdict = %s, want %s (result %+v, warnings %v)", got, tt.want, rep.Results[0], rep.Warnings)
			}
		})
	}
}

func TestCiliumPoliciesIgnoredWithoutCiliumSemantics(t *testing.T) {
	pols, err := policy.Parse([]byte(`
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  endpointSelector: {}
  ingress: [{}]`))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Run([]flow.Flow{tcp(pod("shop", "a"), pod("shop", "web"), 80)}, pols, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Results[0].Blocked() || len(rep.Warnings) == 0 {
		t.Fatalf("want allowed with a warning, got %s %v", rep.Results[0].Verdict, rep.Warnings)
	}
}

func TestUnsupportedCiliumFeaturesWarn(t *testing.T) {
	pols, err := policy.Parse([]byte(`
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: web}}
  egress:
  - toFQDNs: [{matchName: api.github.com}]
    toPorts: [{ports: [{port: "443"}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Run([]flow.Flow{tcp(pod("shop", "web"), ext("140.82.112.5"), 443)}, pols, Options{Cilium: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Warnings) == 0 {
		t.Fatal("expected a warning about toFQDNs")
	}
}
