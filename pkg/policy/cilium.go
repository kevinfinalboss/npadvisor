package policy

import (
	"encoding/json"
	"fmt"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// CiliumPolicy is the subset of CiliumNetworkPolicy and
// CiliumClusterwideNetworkPolicy that npadvisor understands. Unknown fields
// are kept out; the ones that change semantics but aren't evaluated are
// reported by Unsupported.
type CiliumPolicy struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   metav1.ObjectMeta `json:"metadata"`
	Spec       *CiliumRule       `json:"spec,omitempty"`
	Specs      []CiliumRule      `json:"specs,omitempty"`
}

// Clusterwide reports whether this is a CiliumClusterwideNetworkPolicy.
func (p *CiliumPolicy) Clusterwide() bool { return p.Kind == "CiliumClusterwideNetworkPolicy" }

// Name is "namespace/name" (or just name when clusterwide).
func (p *CiliumPolicy) Name() string {
	if p.Clusterwide() {
		return p.Metadata.Name
	}
	return p.Metadata.Namespace + "/" + p.Metadata.Name
}

// Rules returns spec and specs together.
func (p *CiliumPolicy) Rules() []CiliumRule {
	var out []CiliumRule
	if p.Spec != nil {
		out = append(out, *p.Spec)
	}
	return append(out, p.Specs...)
}

// CiliumRule is one rule of a Cilium policy.
type CiliumRule struct {
	EndpointSelector  *metav1.LabelSelector `json:"endpointSelector,omitempty"`
	NodeSelector      *metav1.LabelSelector `json:"nodeSelector,omitempty"`
	Ingress           []CiliumIngressRule   `json:"ingress,omitempty"`
	IngressDeny       []CiliumIngressRule   `json:"ingressDeny,omitempty"`
	Egress            []CiliumEgressRule    `json:"egress,omitempty"`
	EgressDeny        []CiliumEgressRule    `json:"egressDeny,omitempty"`
	EnableDefaultDeny *DefaultDeny          `json:"enableDefaultDeny,omitempty"`
	Description       string                `json:"description,omitempty"`

	// Set when the source document had the key at all, even as an empty
	// list: in Cilium the presence of a section enables default deny.
	HasIngress bool `json:"-"`
	HasEgress  bool `json:"-"`
}

// DefaultDeny overrides the implicit default-deny of a rule.
type DefaultDeny struct {
	Ingress *bool `json:"ingress,omitempty"`
	Egress  *bool `json:"egress,omitempty"`
}

// CiliumIngressRule is an ingress or ingressDeny rule.
type CiliumIngressRule struct {
	FromEndpoints []metav1.LabelSelector `json:"fromEndpoints,omitempty"`
	FromEntities  []string               `json:"fromEntities,omitempty"`
	FromCIDR      []string               `json:"fromCIDR,omitempty"`
	FromCIDRSet   []CIDRRule             `json:"fromCIDRSet,omitempty"`
	ToPorts       []PortRule             `json:"toPorts,omitempty"`

	// Not evaluated; only detected to warn.
	FromRequires json.RawMessage `json:"fromRequires,omitempty"`
	FromNodes    json.RawMessage `json:"fromNodes,omitempty"`
	FromGroups   json.RawMessage `json:"fromGroups,omitempty"`
}

// CiliumEgressRule is an egress or egressDeny rule.
type CiliumEgressRule struct {
	ToEndpoints []metav1.LabelSelector `json:"toEndpoints,omitempty"`
	ToEntities  []string               `json:"toEntities,omitempty"`
	ToCIDR      []string               `json:"toCIDR,omitempty"`
	ToCIDRSet   []CIDRRule             `json:"toCIDRSet,omitempty"`
	ToFQDNs     []FQDNSelector         `json:"toFQDNs,omitempty"`
	ToPorts     []PortRule             `json:"toPorts,omitempty"`

	// Not evaluated; only detected to warn.
	ToServices json.RawMessage `json:"toServices,omitempty"`
	ToRequires json.RawMessage `json:"toRequires,omitempty"`
	ToNodes    json.RawMessage `json:"toNodes,omitempty"`
	ToGroups   json.RawMessage `json:"toGroups,omitempty"`
}

// FQDNSelector selects addresses by the DNS name they were resolved from.
type FQDNSelector struct {
	MatchName    string `json:"matchName,omitempty"`
	MatchPattern string `json:"matchPattern,omitempty"`
}

// CIDRRule is a CIDR with exceptions.
type CIDRRule struct {
	CIDR         string   `json:"cidr,omitempty"`
	Except       []string `json:"except,omitempty"`
	CIDRGroupRef string   `json:"cidrGroupRef,omitempty"`
}

// PortRule restricts a rule to ports (and optionally L7 rules).
type PortRule struct {
	Ports []PortProtocol  `json:"ports,omitempty"`
	Rules json.RawMessage `json:"rules,omitempty"`
}

// PortProtocol is one port, range or named port.
type PortProtocol struct {
	Port     string `json:"port,omitempty"`
	EndPort  int32  `json:"endPort,omitempty"`
	Protocol string `json:"protocol,omitempty"` // TCP, UDP, SCTP, ANY
}

// AllDNS is the L7 rule that sends DNS through Cilium's proxy, allowing every
// query. Cilium only learns the names toFQDNs needs from proxied lookups.
var AllDNS = json.RawMessage(`{"dns":[{"matchPattern":"*"}]}`)

// restrictsL7 reports whether L7 rules narrow what the ports allow. A DNS
// rule for every name (see AllDNS) doesn't.
func restrictsL7(rules json.RawMessage) bool {
	if len(rules) == 0 {
		return false
	}
	var sections map[string]json.RawMessage
	var dns []FQDNSelector
	if json.Unmarshal(rules, &sections) != nil || len(sections) != 1 || json.Unmarshal(sections["dns"], &dns) != nil {
		return true
	}
	for _, d := range dns {
		if d.MatchPattern == "*" {
			return false
		}
	}
	return true
}

func decodeCilium(js []byte) (*CiliumPolicy, error) {
	var p CiliumPolicy
	if err := json.Unmarshal(js, &p); err != nil {
		return nil, err
	}
	// Record which sections were present, as Cilium does.
	var raw struct {
		Spec  map[string]json.RawMessage   `json:"spec"`
		Specs []map[string]json.RawMessage `json:"specs"`
	}
	if err := json.Unmarshal(js, &raw); err != nil {
		return nil, err
	}
	mark := func(r *CiliumRule, m map[string]json.RawMessage) {
		_, ing := m["ingress"]
		_, ingD := m["ingressDeny"]
		_, eg := m["egress"]
		_, egD := m["egressDeny"]
		r.HasIngress, r.HasEgress = ing || ingD, eg || egD
	}
	if p.Spec != nil {
		mark(p.Spec, raw.Spec)
	}
	for i := range p.Specs {
		if i < len(raw.Specs) {
			mark(&p.Specs[i], raw.Specs[i])
		}
	}
	if !p.Clusterwide() && p.Metadata.Namespace == "" {
		p.Metadata.Namespace = "default"
	}
	return &p, nil
}

// Unsupported lists the features of the policy the simulator doesn't
// evaluate, so callers can warn.
func (p *CiliumPolicy) Unsupported() []string {
	set := map[string]bool{}
	for _, r := range p.Rules() {
		if r.NodeSelector != nil {
			set["nodeSelector (host policies)"] = true
		}
		for _, in := range append(append([]CiliumIngressRule{}, r.Ingress...), r.IngressDeny...) {
			if len(in.FromRequires) > 0 {
				set["fromRequires"] = true
			}
			if len(in.FromNodes) > 0 {
				set["fromNodes"] = true
			}
			if len(in.FromGroups) > 0 {
				set["fromGroups"] = true
			}
			for _, c := range in.FromCIDRSet {
				if c.CIDRGroupRef != "" {
					set["cidrGroupRef"] = true
				}
			}
			for _, pr := range in.ToPorts {
				if restrictsL7(pr.Rules) {
					set["L7 rules (evaluated as L4 only)"] = true
				}
			}
		}
		for _, eg := range append(append([]CiliumEgressRule{}, r.Egress...), r.EgressDeny...) {
			if len(eg.ToServices) > 0 {
				set["toServices"] = true
			}
			if len(eg.ToRequires) > 0 {
				set["toRequires"] = true
			}
			if len(eg.ToNodes) > 0 {
				set["toNodes"] = true
			}
			if len(eg.ToGroups) > 0 {
				set["toGroups"] = true
			}
			for _, c := range eg.ToCIDRSet {
				if c.CIDRGroupRef != "" {
					set["cidrGroupRef"] = true
				}
			}
			for _, pr := range eg.ToPorts {
				if restrictsL7(pr.Rules) {
					set["L7 rules (evaluated as L4 only)"] = true
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Validate catches policies Cilium itself would reject or misread.
func (p *CiliumPolicy) Validate() error {
	if p.Spec == nil && len(p.Specs) == 0 {
		return fmt.Errorf("%s %s: neither spec nor specs set", p.Kind, p.Name())
	}
	return nil
}
