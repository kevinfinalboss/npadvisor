// Package simulate evaluates observed flows against a set of NetworkPolicies
// using the Kubernetes NetworkPolicy semantics, answering "what would break
// if these policies were applied?".
package simulate

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Verdict is the outcome of evaluating one flow.
type Verdict string

const (
	Allowed          Verdict = "Allowed"
	BlockedByEgress  Verdict = "BlockedByEgress"  // the source pod may not send it
	BlockedByIngress Verdict = "BlockedByIngress" // the destination pod may not receive it
)

// Result explains the verdict for one flow.
type Result struct {
	Flow    flow.Flow `json:"flow"`
	Verdict Verdict   `json:"verdict"`
	// Isolating lists the policies ("namespace/name") that select the pod on
	// the blocking side without allowing the flow. Empty when allowed.
	Isolating []string `json:"isolating,omitempty"`
	// AllowedBy lists the policies whose rules let the flow through, on the
	// egress and ingress sides. Empty when no policy selects either pod.
	AllowedBy []string `json:"allowedBy,omitempty"`
}

// Blocked reports whether the flow would be dropped.
func (r Result) Blocked() bool { return r.Verdict != Allowed }

// Report is the outcome of a whole simulation.
type Report struct {
	Results []Result `json:"results"`
	Allowed int      `json:"allowed"`
	Blocked int      `json:"blocked"`
	// Warnings are things the simulator could not evaluate exactly.
	Warnings []string `json:"warnings,omitempty"`
}

// Run evaluates every flow against the policies.
func Run(flows []flow.Flow, policies []networkingv1.NetworkPolicy) (*Report, error) {
	e, err := newEngine(policies)
	if err != nil {
		return nil, err
	}
	rep := &Report{}
	for _, f := range flows {
		r := e.evaluate(f)
		rep.Results = append(rep.Results, r)
		if r.Blocked() {
			rep.Blocked++
		} else {
			rep.Allowed++
		}
	}
	rep.Warnings = e.sortedWarnings()
	return rep, nil
}

type compiledPolicy struct {
	np       *networkingv1.NetworkPolicy
	name     string
	selector labels.Selector
	ingress  bool
	egress   bool
}

type engine struct {
	byNamespace map[string][]compiledPolicy
	warnings    map[string]struct{}
}

func newEngine(policies []networkingv1.NetworkPolicy) (*engine, error) {
	e := &engine{byNamespace: map[string][]compiledPolicy{}, warnings: map[string]struct{}{}}
	for i := range policies {
		np := &policies[i]
		sel, err := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector)
		if err != nil {
			return nil, fmt.Errorf("policy %s/%s: podSelector: %w", np.Namespace, np.Name, err)
		}
		cp := compiledPolicy{np: np, name: np.Namespace + "/" + np.Name, selector: sel}
		cp.ingress, cp.egress = policyTypes(np)
		e.byNamespace[np.Namespace] = append(e.byNamespace[np.Namespace], cp)
	}
	return e, nil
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

func (e *engine) warn(format string, args ...any) {
	e.warnings[fmt.Sprintf(format, args...)] = struct{}{}
}

func (e *engine) sortedWarnings() []string {
	out := make([]string, 0, len(e.warnings))
	for w := range e.warnings {
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}

func (e *engine) evaluate(f flow.Flow) Result {
	res := Result{Flow: f, Verdict: Allowed}

	// Egress side: only pods can be isolated.
	if f.Src.IsPod() {
		allowed, isolating, allowedBy := e.check(f.Src, f, true)
		if !allowed {
			res.Verdict = BlockedByEgress
			res.Isolating = isolating
			return res
		}
		res.AllowedBy = append(res.AllowedBy, allowedBy...)
	}
	if f.Dst.IsPod() {
		allowed, isolating, allowedBy := e.check(f.Dst, f, false)
		if !allowed {
			res.Verdict = BlockedByIngress
			res.Isolating = isolating
			res.AllowedBy = nil
			return res
		}
		res.AllowedBy = append(res.AllowedBy, allowedBy...)
	}
	return res
}

// check evaluates one direction for the pod `subject`. For egress the peer is
// the flow's destination, for ingress its source.
func (e *engine) check(subject flow.Endpoint, f flow.Flow, egress bool) (allowed bool, isolating, allowedBy []string) {
	podLabels := labels.Set(subject.Labels)
	isolated := false
	for _, cp := range e.byNamespace[subject.Namespace] {
		if egress && !cp.egress || !egress && !cp.ingress {
			continue
		}
		if !cp.selector.Matches(podLabels) {
			continue
		}
		isolated = true
		if e.policyAllows(cp, f, egress) {
			allowedBy = append(allowedBy, cp.name)
		} else {
			isolating = append(isolating, cp.name)
		}
	}
	if !isolated || len(allowedBy) > 0 {
		return true, nil, allowedBy
	}
	return false, isolating, nil
}

func (e *engine) policyAllows(cp compiledPolicy, f flow.Flow, egress bool) bool {
	if egress {
		for _, rule := range cp.np.Spec.Egress {
			if e.portsMatch(rule.Ports, f, cp) && e.peersMatch(rule.To, f.Dst, cp) {
				return true
			}
		}
		return false
	}
	for _, rule := range cp.np.Spec.Ingress {
		if e.portsMatch(rule.Ports, f, cp) && e.peersMatch(rule.From, f.Src, cp) {
			return true
		}
	}
	return false
}

// peersMatch: an empty peer list matches everything; otherwise any peer must match.
func (e *engine) peersMatch(peers []networkingv1.NetworkPolicyPeer, peer flow.Endpoint, cp compiledPolicy) bool {
	if len(peers) == 0 {
		return true
	}
	for _, p := range peers {
		if e.peerMatches(p, peer, cp) {
			return true
		}
	}
	return false
}

func (e *engine) peerMatches(p networkingv1.NetworkPolicyPeer, peer flow.Endpoint, cp compiledPolicy) bool {
	if p.IPBlock != nil {
		return e.ipBlockMatches(p.IPBlock, peer, cp)
	}
	// podSelector / namespaceSelector only ever select pods.
	if !peer.IsPod() {
		return false
	}
	if p.NamespaceSelector != nil {
		nsSel, err := metav1.LabelSelectorAsSelector(p.NamespaceSelector)
		if err != nil {
			e.warn("policy %s: invalid namespaceSelector: %v", cp.name, err)
			return false
		}
		if !nsSel.Matches(labels.Set(peer.NamespaceLabelsWithName())) {
			return false
		}
	} else if peer.Namespace != cp.np.Namespace {
		// A bare podSelector only selects pods in the policy's namespace.
		return false
	}
	if p.PodSelector != nil {
		podSel, err := metav1.LabelSelectorAsSelector(p.PodSelector)
		if err != nil {
			e.warn("policy %s: invalid podSelector: %v", cp.name, err)
			return false
		}
		return podSel.Matches(labels.Set(peer.Labels))
	}
	return true
}

func (e *engine) ipBlockMatches(b *networkingv1.IPBlock, peer flow.Endpoint, cp compiledPolicy) bool {
	if peer.IP == "" {
		if peer.IsPod() {
			// Pod traffic is normally matched by selectors; without an IP we
			// cannot evaluate the block.
			return false
		}
		e.warn("flow to/from external endpoint without IP, ipBlock in %s not evaluated", cp.name)
		return false
	}
	addr, err := netip.ParseAddr(peer.IP)
	if err != nil {
		e.warn("invalid IP %q in recording", peer.IP)
		return false
	}
	cidr, err := netip.ParsePrefix(b.CIDR)
	if err != nil {
		e.warn("policy %s: invalid ipBlock cidr %q", cp.name, b.CIDR)
		return false
	}
	if !cidr.Contains(addr) {
		return false
	}
	for _, ex := range b.Except {
		exp, err := netip.ParsePrefix(ex)
		if err != nil {
			e.warn("policy %s: invalid ipBlock except %q", cp.name, ex)
			continue
		}
		if exp.Contains(addr) {
			return false
		}
	}
	if peer.IsPod() {
		e.warn("policy %s uses ipBlock that matches pod IP %s; CNI behaviour for pod IPs in ipBlock is implementation-defined", cp.name, peer.IP)
	}
	return true
}

// portsMatch: an empty port list matches all ports.
func (e *engine) portsMatch(ports []networkingv1.NetworkPolicyPort, f flow.Flow, cp compiledPolicy) bool {
	if len(ports) == 0 {
		return true
	}
	for _, p := range ports {
		proto := corev1.ProtocolTCP
		if p.Protocol != nil {
			proto = *p.Protocol
		}
		if string(proto) != f.Protocol {
			continue
		}
		if p.Port == nil {
			return true // all ports of this protocol
		}
		port, ok := e.resolvePort(*p.Port, f, cp)
		if !ok {
			continue
		}
		if p.EndPort != nil {
			if f.Port >= port && f.Port <= *p.EndPort {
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
func (e *engine) resolvePort(p intstr.IntOrString, f flow.Flow, cp compiledPolicy) (int32, bool) {
	if p.Type == intstr.Int {
		return p.IntVal, true
	}
	if n, ok := f.Dst.NamedPorts[p.StrVal]; ok {
		return n, true
	}
	if !f.Dst.IsPod() {
		e.warn("policy %s: named port %q cannot apply to external destination", cp.name, p.StrVal)
	} else if len(f.Dst.NamedPorts) == 0 {
		e.warn("policy %s: named port %q not evaluated, recording has no named ports for %s", cp.name, p.StrVal, f.Dst)
	}
	return 0, false
}
