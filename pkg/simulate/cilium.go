package simulate

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Label keys Cilium derives for every pod identity.
const (
	ciliumNSKey       = "io.kubernetes.pod.namespace"
	ciliumNSLabelsKey = "io.cilium.k8s.namespace.labels."
)

// ciliumRule evaluates one rule of a Cilium policy.
type ciliumRule struct {
	e         *engine
	cp        *policy.CiliumPolicy
	rule      *policy.CiliumRule
	selector  *ciliumSelector
	namespace string // "" for clusterwide
	label     string // policy name, plus "#specN" for multi-rule policies
}

func compileCilium(e *engine, cp *policy.CiliumPolicy, r *policy.CiliumRule, specIdx int) (*ciliumRule, error) {
	c := &ciliumRule{e: e, cp: cp, rule: r, label: cp.Name()}
	if len(cp.Rules()) > 1 {
		c.label = fmt.Sprintf("%s#spec%d", cp.Name(), specIdx)
	}
	if !cp.Clusterwide() {
		c.namespace = cp.Metadata.Namespace
	}
	if r.EndpointSelector == nil {
		// Host policies (nodeSelector) never select pods.
		return c, nil
	}
	sel, err := newCiliumSelector(r.EndpointSelector, c.namespace, false)
	if err != nil {
		return nil, fmt.Errorf("policy %s: endpointSelector: %w", cp.Name(), err)
	}
	c.selector = sel
	return c, nil
}

func (c *ciliumRule) name() string { return c.label }

func (c *ciliumRule) selects(subject flow.Endpoint) bool {
	if c.selector == nil || !subject.IsPod() {
		return false
	}
	if c.namespace != "" && subject.Namespace != c.namespace {
		return false
	}
	return c.selector.matches(subject)
}

func (c *ciliumRule) enforces(egress bool) bool {
	dd := c.rule.EnableDefaultDeny
	if egress {
		if dd != nil && dd.Egress != nil {
			return *dd.Egress
		}
		return c.rule.HasEgress
	}
	if dd != nil && dd.Ingress != nil {
		return *dd.Ingress
	}
	return c.rule.HasIngress
}

func (c *ciliumRule) allows(f flow.Flow, egress bool) []int {
	var idx []int
	if egress {
		for i := range c.rule.Egress {
			if c.egressMatches(&c.rule.Egress[i], f) {
				idx = append(idx, i)
			}
		}
		return idx
	}
	for i := range c.rule.Ingress {
		if c.ingressMatches(&c.rule.Ingress[i], f) {
			idx = append(idx, i)
		}
	}
	return idx
}

func (c *ciliumRule) denies(f flow.Flow, egress bool) bool {
	if egress {
		for i := range c.rule.EgressDeny {
			if c.egressMatches(&c.rule.EgressDeny[i], f) {
				return true
			}
		}
		return false
	}
	for i := range c.rule.IngressDeny {
		if c.ingressMatches(&c.rule.IngressDeny[i], f) {
			return true
		}
	}
	return false
}

func (c *ciliumRule) ingressMatches(r *policy.CiliumIngressRule, f flow.Flow) bool {
	hasL3 := len(r.FromEndpoints) > 0 || len(r.FromEntities) > 0 || len(r.FromCIDR) > 0 ||
		len(r.FromCIDRSet) > 0 || len(r.FromNodes) > 0 || len(r.FromGroups) > 0
	if !hasL3 && len(r.ToPorts) == 0 {
		return false // `{}` selects nothing: it only turns default deny on
	}
	if !c.portsMatch(r.ToPorts, f) {
		return false
	}
	if !hasL3 {
		return true // L4-only rule: any peer on these ports
	}
	return c.peerMatches(f.Src, r.FromEndpoints, r.FromEntities, r.FromCIDR, r.FromCIDRSet)
}

func (c *ciliumRule) egressMatches(r *policy.CiliumEgressRule, f flow.Flow) bool {
	hasL3 := len(r.ToEndpoints) > 0 || len(r.ToEntities) > 0 || len(r.ToCIDR) > 0 ||
		len(r.ToCIDRSet) > 0 || len(r.ToFQDNs) > 0 || len(r.ToServices) > 0 ||
		len(r.ToNodes) > 0 || len(r.ToGroups) > 0
	if !hasL3 && len(r.ToPorts) == 0 {
		return false
	}
	if !c.portsMatch(r.ToPorts, f) {
		return false
	}
	if !hasL3 {
		return true
	}
	return c.peerMatches(f.Dst, r.ToEndpoints, r.ToEntities, r.ToCIDR, r.ToCIDRSet) ||
		c.e.fqdnMatches(c.name(), r.ToFQDNs, f.Dst)
}

func (c *ciliumRule) peerMatches(peer flow.Endpoint, eps []metav1.LabelSelector, entities, cidrs []string, cidrSets []policy.CIDRRule) bool {
	for i := range eps {
		sel, err := newCiliumSelector(&eps[i], c.namespace, true)
		if err != nil {
			c.e.warn("policy %s: invalid endpoint selector: %v", c.name(), err)
			continue
		}
		if sel.unknownKeys != "" {
			c.e.warn("policy %s: selector on %s not evaluated (not in recordings)", c.name(), sel.unknownKeys)
		}
		if peer.IsPod() && sel.matches(peer) {
			return true
		}
	}
	for _, en := range entities {
		if entityMatches(en, peer) {
			return true
		}
	}
	// CIDR rules only ever match identities outside the cluster.
	if peer.IsWorld() {
		for _, cidr := range cidrs {
			if cidrContains(c.e, c.name(), cidr, nil, peer.IP) {
				return true
			}
		}
		for _, cs := range cidrSets {
			if cs.CIDR != "" && cidrContains(c.e, c.name(), cs.CIDR, cs.Except, peer.IP) {
				return true
			}
		}
	}
	return false
}

func entityMatches(entity string, peer flow.Endpoint) bool {
	switch entity {
	case "all":
		return true
	case "world", "world-ipv4", "world-ipv6":
		return peer.IsWorld()
	case "cluster":
		return !peer.IsWorld()
	default:
		return !peer.IsPod() && peer.HasEntity(entity)
	}
}

func (c *ciliumRule) portsMatch(rules []policy.PortRule, f flow.Flow) bool {
	if len(rules) == 0 {
		return true
	}
	for _, pr := range rules {
		if len(pr.Ports) == 0 {
			return true
		}
		for _, pp := range pr.Ports {
			if proto := strings.ToUpper(pp.Protocol); proto != "" && proto != "ANY" && proto != f.Protocol {
				continue
			}
			if pp.Port == "" || pp.Port == "0" {
				return true
			}
			var port int32
			if n, err := strconv.Atoi(pp.Port); err == nil {
				port = int32(n)
			} else {
				var ok bool
				if port, ok = resolvePort(c.e, c.name(), intstr.FromString(pp.Port), f); !ok {
					continue
				}
			}
			if pp.EndPort > 0 {
				if f.Port >= port && f.Port <= pp.EndPort {
					return true
				}
				continue
			}
			if f.Port == port {
				return true
			}
		}
	}
	return false
}

// ciliumSelector matches a Cilium endpoint selector against a pod, using
// the label set Cilium builds for the pod's identity.
type ciliumSelector struct {
	sel labels.Selector
	// For namespaced policies, peer selectors without a namespace
	// requirement are implicitly limited to the policy's namespace.
	impliedNamespace string
	// Keys we don't record (service accounts, reserved identities...).
	unknownKeys string
}

func newCiliumSelector(ls *metav1.LabelSelector, policyNS string, peer bool) (*ciliumSelector, error) {
	norm := &metav1.LabelSelector{MatchLabels: map[string]string{}}
	hasNS := false
	var unknown []string
	note := func(k string) string {
		k = strings.TrimPrefix(strings.TrimPrefix(k, "k8s:"), "any:")
		switch {
		case k == ciliumNSKey:
			hasNS = true
		case strings.HasPrefix(k, "reserved:"), strings.HasPrefix(k, "io.cilium.k8s.policy."):
			unknown = append(unknown, k)
		}
		return k
	}
	for k, v := range ls.MatchLabels {
		norm.MatchLabels[note(k)] = v
	}
	for _, r := range ls.MatchExpressions {
		r.Key = note(r.Key)
		norm.MatchExpressions = append(norm.MatchExpressions, r)
	}
	sel, err := metav1.LabelSelectorAsSelector(norm)
	if err != nil {
		return nil, err
	}
	cs := &ciliumSelector{sel: sel, unknownKeys: strings.Join(unknown, ",")}
	if peer && !hasNS && policyNS != "" {
		cs.impliedNamespace = policyNS
	}
	return cs, nil
}

func (s *ciliumSelector) matches(ep flow.Endpoint) bool {
	if s.unknownKeys != "" {
		return false
	}
	if s.impliedNamespace != "" && ep.Namespace != s.impliedNamespace {
		return false
	}
	set := labels.Set{}
	for k, v := range ep.Labels {
		set[k] = v
	}
	set[ciliumNSKey] = ep.Namespace
	for k, v := range ep.NamespaceLabelsWithName() {
		set[ciliumNSLabelsKey+k] = v
	}
	return s.sel.Matches(set)
}
