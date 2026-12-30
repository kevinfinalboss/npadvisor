// Package simulate evaluates observed flows against a set of policies,
// answering "what would break if these policies were applied?".
//
// Kubernetes NetworkPolicies are evaluated with the upstream semantics.
// With Options.Cilium, the CNI-specific behaviour of Cilium is applied too,
// and the supported subset of CiliumNetworkPolicy /
// CiliumClusterwideNetworkPolicy is evaluated alongside. Cluster admin
// policies (ClusterNetworkPolicy and its predecessors) are evaluated in their
// tiers, before and after those.
package simulate

import (
	"fmt"
	"sort"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
)

// Verdict is the outcome of evaluating one flow.
type Verdict string

const (
	Allowed          Verdict = "Allowed"
	BlockedByEgress  Verdict = "BlockedByEgress"  // the source pod may not send it
	BlockedByIngress Verdict = "BlockedByIngress" // the destination pod may not receive it
)

// Options select CNI-specific semantics.
type Options struct {
	// Cilium applies Cilium's behaviour: ipBlock/CIDR rules only match
	// addresses outside the cluster (never pods, nodes, the apiserver or the
	// ingress proxy), and Cilium policies are evaluated.
	Cilium bool
}

// Result explains the verdict for one flow.
type Result struct {
	Flow    flow.Flow `json:"flow"`
	Verdict Verdict   `json:"verdict"`
	// Isolating lists the policies that select the pod on the blocking side
	// without allowing the flow (or that deny it explicitly).
	Isolating []string `json:"isolating,omitempty"`
	// AllowedBy lists the policies whose rules let the flow through on
	// either side. Empty when no policy selects either pod.
	AllowedBy []string `json:"allowedBy,omitempty"`
	// Tier is "Admin" or "Baseline" when a cluster admin policy blocked the
	// flow, and empty when namespaced or Cilium policies did.
	Tier policy.Tier `json:"tier,omitempty"`
}

// Blocked reports whether the flow would be dropped.
func (r Result) Blocked() bool { return r.Verdict != Allowed }

// Report is the outcome of a whole simulation.
type Report struct {
	Results []Result `json:"results"`
	Allowed int      `json:"allowed"`
	Blocked int      `json:"blocked"`
	// Rules lists every allow rule with the observed traffic it matched.
	Rules []RuleUsage `json:"rules,omitempty"`
	// Workloads lists, for every pod workload in the flows, whether it is
	// isolated in each direction.
	Workloads []WorkloadIsolation `json:"workloads,omitempty"`
	// Warnings are things the simulator could not evaluate exactly.
	Warnings []string `json:"warnings,omitempty"`
}

// Run evaluates every flow against the policies.
func Run(flows []flow.Flow, set *policy.Set, opts Options) (*Report, error) {
	e, err := newEngine(set, opts)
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
	rep.Rules = e.ruleUsage()
	rep.Workloads = e.isolation(flows)
	rep.Warnings = e.sortedWarnings()
	return rep, nil
}

func (e *engine) all() []compiled {
	var out []compiled
	nss := make([]string, 0, len(e.byNamespace))
	for ns := range e.byNamespace {
		nss = append(nss, ns)
	}
	sort.Strings(nss)
	for _, ns := range nss {
		out = append(out, e.byNamespace[ns]...)
	}
	return append(out, e.clusterwide...)
}

func (e *engine) ruleUsage() []RuleUsage {
	var out []RuleUsage
	for _, c := range e.all() {
		for _, r := range c.rules() {
			k := ruleKey(r.Policy, r.Direction, r.Index)
			r.Hits = e.hits[k]
			for m := range e.matched[k] {
				r.Matched = append(r.Matched, m)
			}
			sort.Strings(r.Matched)
			out = append(out, r)
		}
	}
	return out
}

func (e *engine) isolation(flows []flow.Flow) []WorkloadIsolation {
	seen := map[string]flow.Endpoint{}
	for _, f := range flows {
		for _, ep := range []flow.Endpoint{f.Src, f.Dst} {
			if ep.IsPod() {
				if _, ok := seen[ep.Key()]; !ok {
					seen[ep.Key()] = ep
				}
			}
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]WorkloadIsolation, 0, len(keys))
	for _, k := range keys {
		ep := seen[k]
		wi := WorkloadIsolation{Workload: k}
		for _, c := range append(append([]compiled{}, e.byNamespace[ep.Namespace]...), e.clusterwide...) {
			if !c.selects(ep) {
				continue
			}
			wi.Ingress = wi.Ingress || c.enforces(false)
			wi.Egress = wi.Egress || c.enforces(true)
		}
		for _, a := range append(append([]*adminPolicy{}, e.admin...), e.baseline...) {
			wi.Ingress = wi.Ingress || a.closes(ep, false)
			wi.Egress = wi.Egress || a.closes(ep, true)
		}
		out = append(out, wi)
	}
	return out
}

// compiled is one evaluable policy (or one rule of a multi-rule Cilium policy).
type compiled interface {
	name() string
	// selects reports whether the policy applies to the subject pod.
	selects(subject flow.Endpoint) bool
	// enforces reports whether the policy isolates the direction.
	enforces(egress bool) bool
	// allows returns the indexes of the allow rules (in that direction)
	// that match the flow; empty when none does.
	allows(f flow.Flow, egress bool) []int
	// denies reports whether a deny rule matches the flow.
	denies(f flow.Flow, egress bool) bool
	// rules describes every allow rule, for usage reporting.
	rules() []RuleUsage
}

// RuleUsage describes one allow rule of a policy and the observed traffic it
// matched.
type RuleUsage struct {
	Policy    string `json:"policy"`
	Kind      string `json:"kind"` // NetworkPolicy, CiliumNetworkPolicy...
	Direction string `json:"direction"`
	Index     int    `json:"index"`
	// Summary is a short human description of the rule.
	Summary string `json:"summary"`
	// Broad lists what makes the rule wider than a specific peer/port, e.g.
	// "any source", "all ports", "the whole internet".
	Broad []string `json:"broad,omitempty"`
	// Empty is set for a Cilium rule with no peers and no ports (`{}`),
	// which allows nothing and only turns default deny on.
	Empty bool `json:"empty,omitempty"`
	// Unobservable is set when the rule only allows traffic that recordings
	// never contain (node-originated ingress such as kubelet probes), so a
	// zero hit count means nothing.
	Unobservable bool `json:"unobservable,omitempty"`
	// Hits is how many observed flows the rule matched.
	Hits int `json:"hits"`
	// Matched lists the distinct observed "peer port/proto" the rule matched.
	Matched []string `json:"matched,omitempty"`
}

// WorkloadIsolation says whether policies isolate a recorded workload.
type WorkloadIsolation struct {
	Workload string `json:"workload"`
	Ingress  bool   `json:"ingress"`
	Egress   bool   `json:"egress"`
}

func ruleKey(policy, dir string, idx int) string { return fmt.Sprintf("%s|%s|%d", policy, dir, idx) }

type engine struct {
	opts        Options
	byNamespace map[string][]compiled
	clusterwide []compiled
	admin       []*adminPolicy // in evaluation order
	baseline    []*adminPolicy
	warnings    map[string]struct{}
	hits        map[string]int
	matched     map[string]map[string]bool
	// unnamed are the policies that select the current flow's destination by
	// DNS name when the recording has none. Only worth a warning if the flow
	// ends up blocked.
	unnamed []string
}

func newEngine(set *policy.Set, opts Options) (*engine, error) {
	e := &engine{
		opts:        opts,
		byNamespace: map[string][]compiled{},
		warnings:    map[string]struct{}{},
		hits:        map[string]int{},
		matched:     map[string]map[string]bool{},
	}
	if set == nil {
		set = &policy.Set{}
	}
	for i := range set.Kubernetes {
		np := &set.Kubernetes[i]
		c, err := compileK8s(e, np)
		if err != nil {
			return nil, err
		}
		e.byNamespace[np.Namespace] = append(e.byNamespace[np.Namespace], c)
	}
	e.compileAdmin(set.Admin)
	if len(set.Cilium) > 0 && !opts.Cilium {
		e.warn("%d Cilium policies ignored: enable Cilium semantics (--cni cilium) to evaluate them", len(set.Cilium))
	}
	if opts.Cilium {
		for i := range set.Cilium {
			cp := &set.Cilium[i]
			for _, u := range cp.Unsupported() {
				e.warn("policy %s uses %s, which is not evaluated", cp.Name(), u)
			}
			rules := cp.Rules()
			for j := range rules {
				c, err := compileCilium(e, cp, &rules[j], j)
				if err != nil {
					return nil, err
				}
				if cp.Clusterwide() {
					e.clusterwide = append(e.clusterwide, c)
				} else {
					e.byNamespace[cp.Metadata.Namespace] = append(e.byNamespace[cp.Metadata.Namespace], c)
				}
			}
		}
	}
	return e, nil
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
	e.unnamed = nil
	res := e.verdict(f)
	if res.Blocked() {
		for _, p := range e.unnamed {
			e.warn("policy %s selects DNS names, but the recording has none for %s; it may allow that traffic", p, f.Dst)
		}
	}
	return res
}

func (e *engine) verdict(f flow.Flow) Result {
	res := Result{Flow: f, Verdict: Allowed}
	if f.Src.IsPod() {
		c := e.check(f.Src, f, true)
		if !c.allowed {
			res.Verdict = BlockedByEgress
			res.Isolating, res.Tier = c.isolating, c.tier
			return res
		}
		res.AllowedBy = append(res.AllowedBy, c.allowedBy...)
	}
	if f.Dst.IsPod() {
		c := e.check(f.Dst, f, false)
		if !c.allowed {
			res.Verdict = BlockedByIngress
			res.Isolating, res.Tier = c.isolating, c.tier
			res.AllowedBy = nil
			return res
		}
		res.AllowedBy = append(res.AllowedBy, c.allowedBy...)
	}
	return res
}

// checked is the outcome for one direction of a flow.
type checked struct {
	allowed              bool
	isolating, allowedBy []string
	tier                 policy.Tier // set when an admin policy denied it
}

// check evaluates one direction for the pod `subject`. For egress the peer is
// the flow's destination, for ingress its source. The admin tier goes first,
// and the baseline tier only applies to pods no policy isolates.
func (e *engine) check(subject flow.Endpoint, f flow.Flow, egress bool) checked {
	switch action, name := e.tierVerdict(e.admin, subject, f, egress); action {
	case policy.ActionAllow:
		return checked{allowed: true, allowedBy: []string{name}}
	case policy.ActionDeny:
		return checked{isolating: []string{name}, tier: policy.TierAdmin}
	}
	c, isolated := e.checkPolicies(subject, f, egress)
	if isolated || !c.allowed {
		return c
	}
	switch action, name := e.tierVerdict(e.baseline, subject, f, egress); action {
	case policy.ActionAllow:
		c.allowedBy = appendUnique(c.allowedBy, name)
	case policy.ActionDeny:
		return checked{isolating: []string{name}, tier: policy.TierBaseline}
	}
	return c
}

// checkPolicies evaluates NetworkPolicies and Cilium policies, and reports
// whether any isolates the subject. Deny rules win over allows.
func (e *engine) checkPolicies(subject flow.Endpoint, f flow.Flow, egress bool) (c checked, isolated bool) {
	var isolating, allowedBy []string
	candidates := append(append([]compiled{}, e.byNamespace[subject.Namespace]...), e.clusterwide...)
	var denied []string
	for _, c := range candidates {
		if !c.selects(subject) {
			continue
		}
		if c.denies(f, egress) {
			denied = appendUnique(denied, c.name())
			continue
		}
		if !c.enforces(egress) {
			continue
		}
		isolated = true
		if idx := c.allows(f, egress); len(idx) > 0 {
			allowedBy = appendUnique(allowedBy, c.name())
			e.recordHits(c.name(), egress, idx, f)
		} else {
			isolating = appendUnique(isolating, c.name())
		}
	}
	if len(denied) > 0 {
		return checked{isolating: denied}, isolated
	}
	if !isolated || len(allowedBy) > 0 {
		return checked{allowed: true, allowedBy: allowedBy}, isolated
	}
	return checked{isolating: isolating}, true
}

func (e *engine) recordHits(policy string, egress bool, idx []int, f flow.Flow) {
	dir, peer := "ingress", f.Src
	if egress {
		dir, peer = "egress", f.Dst
	}
	m := fmt.Sprintf("%s %d/%s", peer, f.Port, f.Protocol)
	for _, i := range idx {
		k := ruleKey(policy, dir, i)
		e.hits[k]++
		if e.matched[k] == nil {
			e.matched[k] = map[string]bool{}
		}
		e.matched[k][m] = true
	}
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}
