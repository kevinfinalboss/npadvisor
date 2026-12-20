package simulate

import (
	"fmt"
	"net/netip"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// k8sPolicy evaluates a Kubernetes NetworkPolicy.
type k8sPolicy struct {
	e        *engine
	np       *networkingv1.NetworkPolicy
	fullName string
	selector labels.Selector
	ingress  bool
	egress   bool
}

func compileK8s(e *engine, np *networkingv1.NetworkPolicy) (*k8sPolicy, error) {
	sel, err := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector)
	if err != nil {
		return nil, fmt.Errorf("policy %s/%s: podSelector: %w", np.Namespace, np.Name, err)
	}
	p := &k8sPolicy{e: e, np: np, fullName: np.Namespace + "/" + np.Name, selector: sel}
	p.ingress, p.egress = policyTypes(np)
	return p, nil
}

// policyTypes applies the API defaulting: Ingress is always implied when no
// types are given, Egress only when egress rules exist.
func policyTypes(np *networkingv1.NetworkPolicy) (ingress, egress bool) {
	if len(np.Spec.PolicyTypes) == 0 {
		return true, len(np.Spec.Egress) > 0
	}
	for _, t := range np.Spec.PolicyTypes {
		switch t {
		case networkingv1.PolicyTypeIngress:
			ingress = true
		case networkingv1.PolicyTypeEgress:
			egress = true
		}
	}
	return ingress, egress
}

func (p *k8sPolicy) name() string { return p.fullName }

func (p *k8sPolicy) selects(subject flow.Endpoint) bool {
	return subject.Namespace == p.np.Namespace && p.selector.Matches(labels.Set(subject.Labels))
}

func (p *k8sPolicy) enforces(egress bool) bool {
	if egress {
		return p.egress
	}
	return p.ingress
}

func (p *k8sPolicy) denies(flow.Flow, bool) bool { return false }

func (p *k8sPolicy) allows(f flow.Flow, egress bool) []int {
	var idx []int
	if egress {
		for i, rule := range p.np.Spec.Egress {
			if p.portsMatch(rule.Ports, f) && p.peersMatch(rule.To, f.Dst) {
				idx = append(idx, i)
			}
		}
		return idx
	}
	for i, rule := range p.np.Spec.Ingress {
		if p.portsMatch(rule.Ports, f) && p.peersMatch(rule.From, f.Src) {
			idx = append(idx, i)
		}
	}
	return idx
}

// peersMatch: an empty peer list matches everything; otherwise any peer must match.
func (p *k8sPolicy) peersMatch(peers []networkingv1.NetworkPolicyPeer, peer flow.Endpoint) bool {
	if len(peers) == 0 {
		return true
	}
	for _, pp := range peers {
		if p.peerMatches(pp, peer) {
			return true
		}
	}
	return false
}

func (p *k8sPolicy) peerMatches(pp networkingv1.NetworkPolicyPeer, peer flow.Endpoint) bool {
	if pp.IPBlock != nil {
		return p.ipBlockMatches(pp.IPBlock, peer)
	}
	// podSelector / namespaceSelector only ever select pods.
	if !peer.IsPod() {
		return false
	}
	if pp.NamespaceSelector != nil {
		nsSel, err := metav1.LabelSelectorAsSelector(pp.NamespaceSelector)
		if err != nil {
			p.e.warn("policy %s: invalid namespaceSelector: %v", p.fullName, err)
			return false
		}
		if !nsSel.Matches(labels.Set(peer.NamespaceLabelsWithName())) {
			return false
		}
	} else if peer.Namespace != p.np.Namespace {
		// A bare podSelector only selects pods in the policy's namespace.
		return false
	}
	if pp.PodSelector != nil {
		podSel, err := metav1.LabelSelectorAsSelector(pp.PodSelector)
		if err != nil {
			p.e.warn("policy %s: invalid podSelector: %v", p.fullName, err)
			return false
		}
		return podSel.Matches(labels.Set(peer.Labels))
	}
	return true
}

func (p *k8sPolicy) ipBlockMatches(b *networkingv1.IPBlock, peer flow.Endpoint) bool {
	if p.e.opts.Cilium && !peer.IsWorld() {
		// Cilium matches CIDR rules against "world" identities only. Pods,
		// nodes (host/remote-node), the apiserver and the ingress proxy have
		// their own identities and are never selected by an ipBlock, unless
		// policy-cidr-match-mode=nodes is set for nodes.
		if !peer.IsPod() && cidrContains(p.e, p.fullName, b.CIDR, b.Except, peer.IP) {
			p.e.warn("policy %s: ipBlock %s covers %s, but on Cilium ipBlock never matches that identity; use a CiliumNetworkPolicy with toEntities/fromEntities", p.fullName, b.CIDR, peer)
		}
		return false
	}
	if peer.IP == "" {
		if !peer.IsPod() {
			p.e.warn("external endpoint without IP, ipBlock in %s not evaluated", p.fullName)
		}
		return false
	}
	if !cidrContains(p.e, p.fullName, b.CIDR, b.Except, peer.IP) {
		return false
	}
	if peer.IsPod() {
		p.e.warn("policy %s uses ipBlock that matches pod IP %s; CNI behaviour for pod IPs in ipBlock is implementation-defined", p.fullName, peer.IP)
	}
	return true
}

func cidrContains(e *engine, policyName, cidr string, except []string, ip string) bool {
	if ip == "" {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		e.warn("invalid IP %q in recording", ip)
		return false
	}
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		e.warn("policy %s: invalid CIDR %q", policyName, cidr)
		return false
	}
	if !pfx.Contains(addr) {
		return false
	}
	for _, ex := range except {
		exp, err := netip.ParsePrefix(ex)
		if err != nil {
			e.warn("policy %s: invalid CIDR except %q", policyName, ex)
			continue
		}
		if exp.Contains(addr) {
			return false
		}
	}
	return true
}

// portsMatch: an empty port list matches all ports.
func (p *k8sPolicy) portsMatch(ports []networkingv1.NetworkPolicyPort, f flow.Flow) bool {
	if len(ports) == 0 {
		return true
	}
	for _, pp := range ports {
		proto := corev1.ProtocolTCP
		if pp.Protocol != nil {
			proto = *pp.Protocol
		}
		if string(proto) != f.Protocol {
			continue
		}
		if pp.Port == nil {
			return true // all ports of this protocol
		}
		port, ok := resolvePort(p.e, p.fullName, *pp.Port, f)
		if !ok {
			continue
		}
		if pp.EndPort != nil {
			if f.Port >= port && f.Port <= *pp.EndPort {
				return true
			}
			continue
		}
		if f.Port == port {
			return true
		}
	}
	return false
}

// resolvePort turns a named port into a number using the destination pod's
// container ports, as the CNI would.
func resolvePort(e *engine, policyName string, p intstr.IntOrString, f flow.Flow) (int32, bool) {
	if p.Type == intstr.Int {
		return p.IntVal, true
	}
	if n, ok := f.Dst.NamedPorts[p.StrVal]; ok {
		return n, true
	}
	if !f.Dst.IsPod() {
		e.warn("policy %s: named port %q cannot apply to external destination", policyName, p.StrVal)
	} else if len(f.Dst.NamedPorts) == 0 {
		e.warn("policy %s: named port %q not evaluated, recording has no named ports for %s", policyName, p.StrVal, f.Dst)
	}
	return 0, false
}
