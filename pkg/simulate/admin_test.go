package simulate

import (
	"strings"
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
)

const (
	cnpHead = `
---
apiVersion: policy.networking.k8s.io/v1alpha2
kind: ClusterNetworkPolicy
`
	allowWebFromAPI = `
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: web, namespace: shop}
spec:
  podSelector: {matchLabels: {app: web}}
  ingress:
  - from: [{podSelector: {matchLabels: {app: api}}}]`
)

func TestAdminTiers(t *testing.T) {
	api, web, spy := pod("shop", "api"), pod("shop", "web"), pod("other", "spy")
	named := ext("203.0.113.10")
	named.Names = []string{"a.b.example.com"}
	denyAll := cnpHead + `
metadata: {name: deny}
spec:
  tier: %TIER%
  priority: 10
  subject: {namespaces: {}}
  ingress:
  - action: Deny
    from: [{namespaces: {}}]`
	admin := strings.ReplaceAll(denyAll, "%TIER%", "Admin")
	baseline := strings.ReplaceAll(denyAll, "%TIER%", "Baseline")

	tests := []struct {
		name     string
		policies string
		flow     flow.Flow
		want     Verdict
		tier     policy.Tier
	}{
		{"admin deny beats a NetworkPolicy allow", admin + allowWebFromAPI, tcp(api, web, 80), BlockedByIngress, policy.TierAdmin},
		{"baseline deny loses to a NetworkPolicy allow", baseline + allowWebFromAPI, tcp(api, web, 80), Allowed, ""},
		{"baseline deny applies to pods without policies", baseline + allowWebFromAPI, tcp(web, api, 80), BlockedByIngress, policy.TierBaseline},
		{"a pod isolated by a NetworkPolicy never reaches the baseline", baseline + allowWebFromAPI, tcp(spy, web, 80), BlockedByIngress, ""},
		{"admin rules don't touch traffic from outside", admin, tcp(named, web, 80), Allowed, ""},
		{"admin accept beats a NetworkPolicy", cnpHead + `
metadata: {name: monitoring}
spec:
  tier: Admin
  priority: 0
  subject: {pods: {namespaceSelector: {}, podSelector: {matchLabels: {app: web}}}}
  ingress:
  - action: Accept
    from: [{namespaces: {matchLabels: {kubernetes.io/metadata.name: other}}}]
    protocols: [{tcp: {destinationPort: {range: {start: 80, end: 90}}}}]` + allowWebFromAPI, tcp(spy, web, 85), Allowed, ""},
		{"ports outside the range fall through", cnpHead + `
metadata: {name: monitoring}
spec:
  tier: Admin
  priority: 0
  subject: {namespaces: {}}
  ingress:
  - action: Accept
    from: [{namespaces: {}}]
    protocols: [{tcp: {destinationPort: {range: {start: 80, end: 90}}}}, {udp: {}}]` + allowWebFromAPI, tcp(spy, web, 91), BlockedByIngress, ""},
		{"lower priority number wins, and pass skips the rest of the tier", admin + cnpHead + `
metadata: {name: pass}
spec:
  tier: Admin
  priority: 5
  subject: {namespaces: {}}
  ingress:
  - action: Pass
    from: [{namespaces: {matchLabels: {kubernetes.io/metadata.name: shop}}}]`, tcp(api, web, 80), Allowed, ""},
		{"v1alpha1 AdminNetworkPolicy", `
apiVersion: policy.networking.k8s.io/v1alpha1
kind: AdminNetworkPolicy
metadata: {name: old}
spec:
  priority: 1
  subject: {namespaces: {}}
  egress:
  - action: Allow
    to: [{pods: {namespaceSelector: {}, podSelector: {matchLabels: {app: web}}}}]
    ports: [{portNumber: {protocol: TCP, port: 443}}]
  - action: Deny
    to: [{pods: {namespaceSelector: {}, podSelector: {matchLabels: {app: web}}}}]
    ports: [{portRange: {start: 1, end: 1000}}]`, tcp(api, web, 80), BlockedByEgress, policy.TierAdmin},
		{"domain names cover any depth, and precede a deny by network", cnpHead + `
metadata: {name: egress}
spec:
  tier: Admin
  priority: 1
  subject: {namespaces: {}}
  egress:
  - action: Accept
    to: [{domainNames: ["*.example.com"]}]
  - action: Deny
    to: [{networks: [0.0.0.0/0]}]`, tcp(api, named, 443), Allowed, ""},
		{"deny by network", cnpHead + `
metadata: {name: egress}
spec:
  tier: Baseline
  priority: 1
  subject: {namespaces: {}}
  egress:
  - action: Deny
    to: [{networks: [0.0.0.0/0]}]`, tcp(api, named, 443), BlockedByEgress, policy.TierBaseline},
		{"an unknown peer fails closed", cnpHead + `
metadata: {name: future}
spec:
  tier: Admin
  priority: 1
  subject: {namespaces: {}}
  ingress:
  - action: Pass
    from: [{galaxies: {}}]`, tcp(api, web, 80), BlockedByIngress, policy.TierAdmin},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			set, err := policy.Parse([]byte(tt.policies))
			if err != nil {
				t.Fatal(err)
			}
			rep, err := Run([]flow.Flow{tt.flow}, set, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if r := rep.Results[0]; r.Verdict != tt.want || r.Tier != tt.tier {
				t.Errorf("got %s (tier %q), want %s (tier %q); by %v, warnings %v", r.Verdict, r.Tier, tt.want, tt.tier, r.Isolating, rep.Warnings)
			}
		})
	}
}

func TestAdminSamePriorityConflictWarns(t *testing.T) {
	rule := func(name, action string) string {
		return cnpHead + `
metadata: {name: ` + name + `}
spec:
  tier: Admin
  priority: 1
  subject: {namespaces: {}}
  ingress: [{action: ` + action + `, from: [{namespaces: {}}]}]`
	}
	set, err := policy.Parse([]byte(rule("a", "Accept") + rule("b", "Deny")))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Run([]flow.Flow{tcp(pod("shop", "api"), pod("shop", "web"), 80)}, set, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), "undefined") {
		t.Errorf("no warning about the conflict: %v", rep.Warnings)
	}
}

func TestFQDN(t *testing.T) {
	for _, tt := range []struct {
		pattern, name string
		want          bool
	}{
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "a.b.example.com", false}, // one label only
		{"*.example.com", "example.com", false},
		{"**.example.com", "a.b.example.com", true},
		{"**.example.com", "example.com", false},
		{"api-*.Example.com.", "api-eu.example.com", true},
		{"*", "anything.at.all", true},
		{"exampleXcom", "example.com", false},
		{"example.com", "exampleXcom", false}, // dots are literal
	} {
		e, err := newEngine(nil, Options{})
		if err != nil {
			t.Fatal(err)
		}
		peer := ext("203.0.113.10")
		peer.Names = []string{tt.name}
		if got := e.fqdnMatches("p", []policy.FQDNSelector{{MatchPattern: tt.pattern}}, peer); got != tt.want {
			t.Errorf("%q matches %q = %v, want %v", tt.pattern, tt.name, got, tt.want)
		}
	}
}
