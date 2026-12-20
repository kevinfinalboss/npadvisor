// Package generate turns observed flows into least-privilege NetworkPolicies.
//
// For every namespace that has pods in the recording it can emit a
// default-deny policy, plus one policy per workload allowing exactly the
// ingress and egress that was observed for it.
package generate

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Options tune the generated policies.
type Options struct {
	// DefaultDeny adds a deny-all (ingress and egress) policy per namespace.
	DefaultDeny bool
	// Namespaces restricts output to these namespaces. Empty means all
	// except ExcludeNamespaces.
	Namespaces []string
	// ExcludeNamespaces are never given policies unless listed explicitly in
	// Namespaces. Defaults to the Kubernetes system namespaces, where a
	// recording rarely sees all traffic and a default-deny breaks the cluster.
	ExcludeNamespaces []string
	// ExternalPrefixLen is the prefix length used to group external IPs into
	// ipBlocks (32 keeps one /32 per IP; 24 groups by /24). IPv6 uses
	// ExternalPrefixLen6.
	ExternalPrefixLen  int
	ExternalPrefixLen6 int
}

// DefaultOptions are the options used by the CLI unless overridden.
func DefaultOptions() Options {
	return Options{
		DefaultDeny:        true,
		ExcludeNamespaces:  []string{"kube-system", "kube-public", "kube-node-lease"},
		ExternalPrefixLen:  32,
		ExternalPrefixLen6: 128,
	}
}

// ManagedByLabel marks every generated object.
const ManagedByLabel = "app.kubernetes.io/managed-by"

// noisyLabels never make good selectors: they change per pod or per rollout.
var noisyLabels = map[string]bool{
	"pod-template-hash":                   true,
	"controller-revision-hash":            true,
	"pod-template-generation":             true,
	"statefulset.kubernetes.io/pod-name":  true,
	"apps.kubernetes.io/pod-index":        true,
	"batch.kubernetes.io/controller-uid":  true,
	"batch.kubernetes.io/job-name":        true,
	"controller-uid":                      true,
	"job-name":                            true,
	"security.istio.io/tlsMode":           true,
	"service.istio.io/canonical-revision": true,
}

// preferredLabels, in order, give a stable workload identity when present.
var preferredLabels = [][]string{
	{"app.kubernetes.io/name", "app.kubernetes.io/instance"},
	{"app.kubernetes.io/name"},
	{"app", "component"},
	{"app"},
	{"k8s-app"},
	{"name"},
}

// SelectorLabels picks the labels used to select a workload's pods.
func SelectorLabels(podLabels map[string]string) map[string]string {
	for _, set := range preferredLabels {
		out := map[string]string{}
		for _, k := range set {
			if v, ok := podLabels[k]; ok {
				out[k] = v
			}
		}
		if len(out) == len(set) {
			return out
		}
	}
	out := map[string]string{}
	for k, v := range podLabels {
		if !noisyLabels[k] {
			out[k] = v
		}
	}
	return out
}

type portKey struct {
	port  int32
	proto string
}

type peerKey string

// peerRules collects, per peer, the ports seen.
type peerRules struct {
	peers map[peerKey]networkingv1.NetworkPolicyPeer
	ports map[peerKey]map[portKey]bool
}

func newPeerRules() *peerRules {
	return &peerRules{peers: map[peerKey]networkingv1.NetworkPolicyPeer{}, ports: map[peerKey]map[portKey]bool{}}
}

func (r *peerRules) add(k peerKey, peer networkingv1.NetworkPolicyPeer, pk portKey) {
	r.peers[k] = peer
	if r.ports[k] == nil {
		r.ports[k] = map[portKey]bool{}
	}
	r.ports[k][pk] = true
}

type workload struct {
	ep      flow.Endpoint
	ingress *peerRules
	egress  *peerRules
}

// Result is the output of Generate.
type Result struct {
	Policies []networkingv1.NetworkPolicy
	Warnings []string
}

// Generate builds policies from flows.
func Generate(flows []flow.Flow, opts Options) (*Result, error) {
	if opts.ExternalPrefixLen == 0 {
		opts.ExternalPrefixLen = 32
	}
	if opts.ExternalPrefixLen6 == 0 {
		opts.ExternalPrefixLen6 = 128
	}
	wanted := map[string]bool{}
	for _, ns := range opts.Namespaces {
		wanted[ns] = true
	}
	excluded := map[string]bool{}
	for _, ns := range opts.ExcludeNamespaces {
		excluded[ns] = true
	}
	include := func(ns string) bool {
		if len(wanted) > 0 {
			return wanted[ns]
		}
		return !excluded[ns]
	}

	res := &Result{}
	warned := map[string]bool{}
	warn := func(format string, args ...any) {
		w := fmt.Sprintf(format, args...)
		if !warned[w] {
			warned[w] = true
			res.Warnings = append(res.Warnings, w)
		}
	}

	workloads := map[string]*workload{}
	get := func(ep flow.Endpoint) *workload {
		k := ep.Key()
		w, ok := workloads[k]
		if !ok {
			w = &workload{ep: ep, ingress: newPeerRules(), egress: newPeerRules()}
			workloads[k] = w
		}
		return w
	}

	for _, f := range flows {
		pk := portKey{port: f.Port, proto: f.Protocol}
		if f.Src.IsPod() && include(f.Src.Namespace) {
			k, peer, err := peerFor(f.Dst, f.Src.Namespace, opts)
			if err != nil {
				warn("skipping egress %s: %v", f, err)
			} else {
				get(f.Src).egress.add(k, peer, pk)
			}
		}
		if f.Dst.IsPod() && include(f.Dst.Namespace) {
			k, peer, err := peerFor(f.Src, f.Dst.Namespace, opts)
			if err != nil {
				warn("skipping ingress %s: %v", f, err)
			} else {
				get(f.Dst).ingress.add(k, peer, pk)
			}
		}
	}

	keys := make([]string, 0, len(workloads))
	namespaces := map[string]bool{}
	for k, w := range workloads {
		keys = append(keys, k)
		namespaces[w.ep.Namespace] = true
		if len(SelectorLabels(w.ep.Labels)) == 0 {
			warn("%s has no usable labels; its policy would select every pod in the namespace, skipped", w.ep)
		}
	}
	sort.Strings(keys)

	if opts.DefaultDeny {
		nsList := make([]string, 0, len(namespaces))
		for ns := range namespaces {
			nsList = append(nsList, ns)
		}
		sort.Strings(nsList)
		for _, ns := range nsList {
			res.Policies = append(res.Policies, defaultDeny(ns))
		}
	}

	for _, k := range keys {
		w := workloads[k]
		sel := SelectorLabels(w.ep.Labels)
		if len(sel) == 0 {
			continue
		}
		res.Policies = append(res.Policies, workloadPolicy(w, sel))
	}
	return res, nil
}

func objectMeta(name, ns string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name:      name,
		Namespace: ns,
		Labels:    map[string]string{ManagedByLabel: "npadvisor"},
	}
}

func defaultDeny(ns string) networkingv1.NetworkPolicy {
	return networkingv1.NetworkPolicy{
		ObjectMeta: objectMeta("default-deny-all", ns),
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		},
	}
}

func workloadPolicy(w *workload, sel map[string]string) networkingv1.NetworkPolicy {
	np := networkingv1.NetworkPolicy{
		ObjectMeta: objectMeta(policyName(w.ep.Workload), w.ep.Namespace),
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: sel},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		},
	}
	for _, g := range group(w.ingress) {
		np.Spec.Ingress = append(np.Spec.Ingress, networkingv1.NetworkPolicyIngressRule{From: g.peers, Ports: g.ports})
	}
	for _, g := range group(w.egress) {
		np.Spec.Egress = append(np.Spec.Egress, networkingv1.NetworkPolicyEgressRule{To: g.peers, Ports: g.ports})
	}
	return np
}

// policyName keeps names DNS-1123 compliant and within 63 chars.
func policyName(workload string) string {
	name := strings.ToLower(workload) + "-npadvisor"
	if len(name) > 63 {
		name = strings.TrimRight(name[:63], "-.")
	}
	return name
}

type rule struct {
	peers []networkingv1.NetworkPolicyPeer
	ports []networkingv1.NetworkPolicyPort
}

// group merges peers that share the exact same port set into one rule, which
// keeps policies short (e.g. every frontend-ish client of :8080 in one rule).
func group(r *peerRules) []rule {
	bySig := map[string]*rule{}
	var sigs []string
	peerKeys := make([]string, 0, len(r.peers))
	for k := range r.peers {
		peerKeys = append(peerKeys, string(k))
	}
	sort.Strings(peerKeys)
	for _, k := range peerKeys {
		ports := sortedPorts(r.ports[peerKey(k)])
		sig := portsSignature(ports)
		g, ok := bySig[sig]
		if !ok {
			g = &rule{}
			for _, p := range ports {
				proto := corev1.Protocol(p.proto)
				port := intstr.FromInt32(p.port)
				g.ports = append(g.ports, networkingv1.NetworkPolicyPort{Protocol: &proto, Port: &port})
			}
			bySig[sig] = g
			sigs = append(sigs, sig)
		}
		g.peers = append(g.peers, r.peers[peerKey(k)])
	}
	sort.Strings(sigs)
	out := make([]rule, 0, len(sigs))
	for _, s := range sigs {
		out = append(out, *bySig[s])
	}
	return out
}

func sortedPorts(m map[portKey]bool) []portKey {
	out := make([]portKey, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].port != out[j].port {
			return out[i].port < out[j].port
		}
		return out[i].proto < out[j].proto
	})
	return out
}

func portsSignature(ps []portKey) string {
	var b strings.Builder
	for _, p := range ps {
		fmt.Fprintf(&b, "%05d/%s,", p.port, p.proto)
	}
	return b.String()
}

// peerFor builds the peer that selects `ep` from a policy living in `policyNS`.
func peerFor(ep flow.Endpoint, policyNS string, opts Options) (peerKey, networkingv1.NetworkPolicyPeer, error) {
	if ep.IsPod() {
		sel := SelectorLabels(ep.Labels)
		if len(sel) == 0 {
			return "", networkingv1.NetworkPolicyPeer{}, fmt.Errorf("peer %s has no usable labels", ep)
		}
		peer := networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{MatchLabels: sel}}
		if ep.Namespace != policyNS {
			peer.NamespaceSelector = &metav1.LabelSelector{
				MatchLabels: map[string]string{"kubernetes.io/metadata.name": ep.Namespace},
			}
		}
		return peerKey("pod/" + ep.Key()), peer, nil
	}
	addr, err := netip.ParseAddr(ep.IP)
	if err != nil {
		return "", networkingv1.NetworkPolicyPeer{}, fmt.Errorf("external endpoint has invalid IP %q", ep.IP)
	}
	bits := opts.ExternalPrefixLen
	if addr.Is6() {
		bits = opts.ExternalPrefixLen6
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return "", networkingv1.NetworkPolicyPeer{}, err
	}
	cidr := prefix.String()
	return peerKey("ip/" + cidr), networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: cidr}}, nil
}
