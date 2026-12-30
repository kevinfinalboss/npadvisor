package simulate

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func (p *k8sPolicy) rules() []RuleUsage {
	var out []RuleUsage
	for i, r := range p.np.Spec.Ingress {
		out = append(out, p.describe("ingress", i, r.From, r.Ports))
	}
	for i, r := range p.np.Spec.Egress {
		out = append(out, p.describe("egress", i, r.To, r.Ports))
	}
	return out
}

func (p *k8sPolicy) describe(dir string, idx int, peers []networkingv1.NetworkPolicyPeer, ports []networkingv1.NetworkPolicyPort) RuleUsage {
	u := RuleUsage{Policy: p.fullName, Kind: "NetworkPolicy", Direction: dir, Index: idx}
	var parts []string
	if len(peers) == 0 {
		parts = append(parts, "any peer")
		u.Broad = append(u.Broad, "any peer (no from/to)")
	}
	for _, pp := range peers {
		d, broad := describeK8sPeer(pp, p.np.Namespace)
		parts = append(parts, d)
		if broad != "" {
			u.Broad = append(u.Broad, broad)
		}
	}
	portStr, allPorts := describeK8sPorts(ports)
	if allPorts {
		u.Broad = append(u.Broad, "all ports")
	}
	u.Summary = fmt.Sprintf("%s %s on %s", preposition(dir), strings.Join(parts, ", "), portStr)
	return u
}

func preposition(dir string) string {
	if dir == "egress" {
		return "to"
	}
	return "from"
}

func describeK8sPeer(pp networkingv1.NetworkPolicyPeer, policyNS string) (desc, broad string) {
	if pp.IPBlock != nil {
		desc = pp.IPBlock.CIDR
		if len(pp.IPBlock.Except) > 0 {
			desc += " except " + strings.Join(pp.IPBlock.Except, ",")
		}
		if isWholeInternet(pp.IPBlock.CIDR) {
			broad = "the whole internet (" + pp.IPBlock.CIDR + ")"
		}
		return desc, broad
	}
	pods := "all pods"
	if pp.PodSelector != nil && !emptySelector(pp.PodSelector) {
		pods = "pods " + formatSelector(pp.PodSelector)
	}
	switch {
	case pp.NamespaceSelector == nil:
		desc = pods + " in " + policyNS
		if pods == "all pods" {
			broad = "every pod in namespace " + policyNS
		}
	case emptySelector(pp.NamespaceSelector):
		desc = pods + " in all namespaces"
		if pods == "all pods" {
			broad = "every pod in the cluster"
		}
	default:
		desc = pods + " in namespaces " + formatSelector(pp.NamespaceSelector)
		if pods == "all pods" {
			broad = "every pod in namespaces " + formatSelector(pp.NamespaceSelector)
		}
	}
	return desc, broad
}

func describeK8sPorts(ports []networkingv1.NetworkPolicyPort) (string, bool) {
	if len(ports) == 0 {
		return "all ports", true
	}
	var out []string
	all := false
	for _, p := range ports {
		proto := "TCP"
		if p.Protocol != nil {
			proto = string(*p.Protocol)
		}
		switch {
		case p.Port == nil:
			out = append(out, "all "+proto)
			all = true
		case p.EndPort != nil:
			out = append(out, fmt.Sprintf("%s-%d/%s", p.Port.String(), *p.EndPort, proto))
		default:
			out = append(out, p.Port.String()+"/"+proto)
		}
	}
	return strings.Join(out, ","), all
}

func (c *ciliumRule) rules() []RuleUsage {
	kind := c.cp.Kind
	var out []RuleUsage
	for i := range c.rule.Ingress {
		r := &c.rule.Ingress[i]
		out = append(out, c.describe(kind, "ingress", i, r.FromEndpoints, r.FromEntities, r.FromCIDR, r.FromCIDRSet, nil, r.ToPorts,
			len(r.FromNodes) > 0 || len(r.FromGroups) > 0))
	}
	for i := range c.rule.Egress {
		r := &c.rule.Egress[i]
		out = append(out, c.describe(kind, "egress", i, r.ToEndpoints, r.ToEntities, r.ToCIDR, r.ToCIDRSet, r.ToFQDNs, r.ToPorts,
			len(r.ToServices) > 0 || len(r.ToNodes) > 0 || len(r.ToGroups) > 0))
	}
	return out
}

func (c *ciliumRule) describe(kind, dir string, idx int, eps []metav1.LabelSelector, entities, cidrs []string, cidrSets []policy.CIDRRule, fqdns []policy.FQDNSelector, ports []policy.PortRule, other bool) RuleUsage {
	u := RuleUsage{Policy: c.name(), Kind: kind, Direction: dir, Index: idx}
	var parts []string
	for i := range eps {
		if emptySelector(&eps[i]) {
			scope := "namespace " + c.namespace
			if c.namespace == "" {
				scope = "the cluster"
			}
			parts = append(parts, "all pods in "+scope)
			u.Broad = append(u.Broad, "every pod in "+scope)
			continue
		}
		parts = append(parts, "pods "+formatSelector(&eps[i]))
	}
	if dir == "ingress" && len(eps) == 0 && len(cidrs) == 0 && len(cidrSets) == 0 && !other && len(entities) > 0 {
		u.Unobservable = true
		for _, en := range entities {
			if en != "host" && en != "health" {
				u.Unobservable = false
			}
		}
	}
	for _, en := range entities {
		parts = append(parts, "entity "+en)
		switch en {
		case "all", "world", "world-ipv4", "world-ipv6", "cluster":
			u.Broad = append(u.Broad, "entity "+en)
		}
	}
	for _, cidr := range cidrs {
		parts = append(parts, cidr)
		if isWholeInternet(cidr) {
			u.Broad = append(u.Broad, "the whole internet ("+cidr+")")
		}
	}
	for _, cs := range cidrSets {
		d := cs.CIDR
		if len(cs.Except) > 0 {
			d += " except " + strings.Join(cs.Except, ",")
		}
		parts = append(parts, d)
		if isWholeInternet(cs.CIDR) {
			u.Broad = append(u.Broad, "the whole internet ("+cs.CIDR+")")
		}
	}
	for _, fq := range fqdns {
		if everyName.MatchString(fq.MatchPattern) {
			u.Broad = append(u.Broad, "any DNS name")
		}
		parts = append(parts, fq.MatchName+fq.MatchPattern)
	}
	if other {
		parts = append(parts, "(service/node/group selectors)")
	}
	if len(parts) == 0 {
		if len(ports) == 0 {
			parts = append(parts, "nothing (empty rule: default deny only)")
			u.Empty = true
		} else {
			parts = append(parts, "any peer")
			u.Broad = append(u.Broad, "any peer (ports only)")
		}
	}
	portStr := "all ports"
	if len(ports) == 0 {
		if len(parts) > 0 && !strings.HasPrefix(parts[0], "nothing") {
			u.Broad = append(u.Broad, "all ports")
		}
	} else {
		var ps []string
		for _, pr := range ports {
			if len(pr.Ports) == 0 {
				ps = append(ps, "all")
				u.Broad = append(u.Broad, "all ports")
			}
			for _, pp := range pr.Ports {
				proto := pp.Protocol
				if proto == "" {
					proto = "ANY"
				}
				port := pp.Port
				if port == "" || port == "0" {
					port = "all"
				}
				if pp.EndPort > 0 {
					port = fmt.Sprintf("%s-%d", port, pp.EndPort)
				}
				ps = append(ps, port+"/"+proto)
			}
		}
		portStr = strings.Join(ps, ",")
	}
	u.Summary = fmt.Sprintf("%s %s on %s", preposition(dir), strings.Join(parts, ", "), portStr)
	return u
}

// formatSelector renders a selector like kubectl does, but also accepts the
// prefixed keys Cilium uses ("k8s:io.kubernetes.pod.namespace").
func formatSelector(s *metav1.LabelSelector) string {
	var parts []string
	keys := make([]string, 0, len(s.MatchLabels))
	for k := range s.MatchLabels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, strings.TrimPrefix(k, "k8s:")+"="+s.MatchLabels[k])
	}
	for _, e := range s.MatchExpressions {
		key := strings.TrimPrefix(e.Key, "k8s:")
		switch e.Operator {
		case metav1.LabelSelectorOpExists:
			parts = append(parts, key)
		case metav1.LabelSelectorOpDoesNotExist:
			parts = append(parts, "!"+key)
		default:
			parts = append(parts, fmt.Sprintf("%s %s (%s)", key, strings.ToLower(string(e.Operator)), strings.Join(e.Values, ",")))
		}
	}
	if len(parts) == 0 {
		return "<all>"
	}
	return strings.Join(parts, ",")
}

func emptySelector(s *metav1.LabelSelector) bool {
	return s != nil && len(s.MatchLabels) == 0 && len(s.MatchExpressions) == 0
}

func isWholeInternet(cidr string) bool {
	p, err := netip.ParsePrefix(cidr)
	return err == nil && p.Bits() == 0
}
