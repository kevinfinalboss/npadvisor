package simulate

import (
	"sort"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// adminPolicy evaluates a policy of policy.networking.k8s.io. Unlike
// NetworkPolicies these don't isolate pods: within a tier the first matching
// rule, by policy priority and then rule order, decides.
type adminPolicy struct {
	e *engine
	p *policy.AdminPolicy
}

// compileAdmin splits the policies by tier, in evaluation order.
func (e *engine) compileAdmin(pols []policy.AdminPolicy) {
	for i := range pols {
		a := &adminPolicy{e: e, p: &pols[i]}
		if a.p.Tier == policy.TierAdmin {
			e.admin = append(e.admin, a)
		} else {
			e.baseline = append(e.baseline, a)
		}
	}
	for _, tier := range [][]*adminPolicy{e.admin, e.baseline} {
		sort.SliceStable(tier, func(i, j int) bool {
			if tier[i].p.Priority != tier[j].p.Priority {
				return tier[i].p.Priority < tier[j].p.Priority
			}
			return tier[i].p.Name() < tier[j].p.Name()
		})
	}
	if len(pols) > 0 {
		e.warn("%d cluster admin policies evaluated as enforced; check that your CNI implements them (many don't, or need it enabled)", len(pols))
	}
}

// tierVerdict returns the action of the first rule of the tier that matches,
// and the policy it belongs to. An empty action means none did.
func (e *engine) tierVerdict(tier []*adminPolicy, subject flow.Endpoint, f flow.Flow, egress bool) (policy.Action, string) {
	var (
		action policy.Action
		winner *adminPolicy
	)
	for _, a := range tier {
		if winner != nil && a.p.Priority != winner.p.Priority {
			break
		}
		got := a.verdict(subject, f, egress)
		switch {
		case got == "":
		case winner == nil:
			action, winner = got, a
		case got != action:
			e.warn("%s and %s have the same priority and disagree on %s; which one wins is undefined", winner.p.Name(), a.p.Name(), f)
		}
	}
	if winner == nil {
		return "", ""
	}
	return action, winner.p.Name()
}

func (a *adminPolicy) verdict(subject flow.Endpoint, f flow.Flow, egress bool) policy.Action {
	if !a.peerMatches(a.p.Subject, subject) {
		return ""
	}
	rules, peer := a.p.Ingress, f.Src
	if egress {
		rules, peer = a.p.Egress, f.Dst
	}
	for _, r := range rules {
		if !a.portsMatch(r.Ports, f) {
			continue
		}
		if len(r.Peers) == 0 {
			return r.Action
		}
		for _, p := range r.Peers {
			if !p.Known() {
				// The API asks implementations to fail closed here.
				a.e.warn("%s uses a peer selector npadvisor doesn't know; treated as deny", a.p.Name())
				if r.Action != policy.ActionAllow {
					return policy.ActionDeny
				}
				continue
			}
			if a.peerMatches(p, peer) {
				return r.Action
			}
		}
	}
	return ""
}

func (a *adminPolicy) peerMatches(p policy.AdminPeer, ep flow.Endpoint) bool {
	switch {
	case p.Namespaces != nil:
		return ep.IsPod() && a.selects(p.Namespaces, ep.NamespaceLabelsWithName())
	case p.Pods != nil:
		return ep.IsPod() && a.selects(&p.Pods.NamespaceSelector, ep.NamespaceLabelsWithName()) &&
			a.selects(&p.Pods.PodSelector, ep.Labels)
	case p.Nodes != nil:
		if !ep.HasEntity("host") && !ep.HasEntity("remote-node") {
			return false
		}
		if emptySelector(p.Nodes) {
			return true
		}
		a.e.warn("%s selects nodes by label, which recordings don't have; that peer is not evaluated", a.p.Name())
		return false
	case len(p.Networks) > 0:
		for _, cidr := range p.Networks {
			if !cidrContains(a.e, a.p.Name(), cidr, nil, ep.IP) {
				continue
			}
			if a.e.opts.Cilium && !ep.IsWorld() {
				a.e.warn("%s: network %s covers %s, but by default Cilium doesn't match cluster addresses by CIDR (policyCIDRMatchMode)", a.p.Name(), cidr, ep)
				continue
			}
			return true
		}
		return false
	default:
		for _, name := range p.DomainNames {
			// Here "*." covers any depth of subdomains: Cilium's "**.".
			sel := policy.FQDNSelector{MatchName: name}
			if len(name) > 1 && name[:2] == "*." {
				sel = policy.FQDNSelector{MatchPattern: "*" + name}
			}
			if a.e.fqdnMatches(a.p.Name(), []policy.FQDNSelector{sel}, ep) {
				return true
			}
		}
		return false
	}
}

func (a *adminPolicy) selects(ls *metav1.LabelSelector, set map[string]string) bool {
	sel, err := metav1.LabelSelectorAsSelector(ls)
	if err != nil {
		a.e.warn("%s: invalid selector: %v", a.p.Name(), err)
		return false
	}
	return sel.Matches(labels.Set(set))
}

func (a *adminPolicy) portsMatch(ports []policy.AdminPort, f flow.Flow) bool {
	if len(ports) == 0 {
		return true
	}
	for _, p := range ports {
		if p.Name != "" {
			if n, ok := resolvePort(a.e, a.p.Name(), intstr.FromString(p.Name), f); ok && n == f.Port {
				return true
			}
			continue
		}
		if p.Protocol != f.Protocol {
			continue
		}
		if p.Port == 0 || p.Port == f.Port || (p.EndPort > 0 && f.Port >= p.Port && f.Port <= p.EndPort) {
			return true
		}
	}
	return false
}

// closes reports whether the policy denies the subject everything from (or
// to) other pods, which protects it much like a default deny.
func (a *adminPolicy) closes(subject flow.Endpoint, egress bool) bool {
	if !a.peerMatches(a.p.Subject, subject) {
		return false
	}
	rules := a.p.Ingress
	if egress {
		rules = a.p.Egress
	}
	for _, r := range rules {
		if r.Action != policy.ActionDeny || len(r.Ports) > 0 {
			continue
		}
		if len(r.Peers) == 0 {
			return true
		}
		for _, p := range r.Peers {
			if emptySelector(p.Namespaces) ||
				(p.Pods != nil && emptySelector(&p.Pods.NamespaceSelector) && emptySelector(&p.Pods.PodSelector)) {
				return true
			}
		}
	}
	return false
}
