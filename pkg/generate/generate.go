// Package generate turns observed flows into least-privilege network policies.
//
// For every namespace that has pods in the recording it can emit a
// default-deny policy, plus one NetworkPolicy per workload allowing exactly
// the ingress and egress that was observed for it. With Options.Cilium,
// traffic to and from Cilium's special identities (the ingress proxy, nodes,
// the apiserver), which a NetworkPolicy can't express on Cilium, goes into a
// companion CiliumNetworkPolicy per workload, and so does egress to hosts
// whose DNS name was recorded.
package generate

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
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
	// CollapseExternal: when a workload talks to more than this many public
	// addresses in one direction (P2P, crawlers, webhooks to many SaaS), they
	// are replaced by a single "internet" ipBlock (0.0.0.0/0 minus private
	// ranges). If the ports are as varied, the port restriction is dropped
	// too. 0 disables.
	CollapseExternal int
	// Cilium emits CiliumNetworkPolicies for Cilium's special identities.
	Cilium bool
	// FQDN allows egress to addresses whose DNS name was recorded by that
	// name (toFQDNs) instead of by IP. Needs Cilium.
	FQDN bool
	// Direction limits generation to "ingress" or "egress" rules. Policies
	// then only declare that policyType, so they never isolate the other
	// direction. Empty means both.
	Direction string
	// NameSuffix is appended to generated policy names ("-npadvisor" + suffix).
	NameSuffix string
}

// DefaultOptions are the options used by the CLI unless overridden.
func DefaultOptions() Options {
	return Options{
		DefaultDeny:        true,
		ExcludeNamespaces:  []string{"kube-system", "kube-public", "kube-node-lease"},
		ExternalPrefixLen:  32,
		ExternalPrefixLen6: 128,
		CollapseExternal:   8,
		FQDN:               true,
	}
}

// ManagedByLabel marks every generated object.
const ManagedByLabel = "app.kubernetes.io/managed-by"

// privateV4 / privateV6 are left out of the collapsed "internet" block.
var (
	privateV4 = []string{"10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"}
	privateV6 = []string{"fc00::/7", "fe80::/10"}
)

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

// portKey is a port and protocol; port 0 means every port of the protocol.
type portKey struct {
	port  int32
	proto string
}

type peerKey string

// peerRules collects, per peer, the ports seen.
type peerRules struct {
	peers map[peerKey]networkingv1.NetworkPolicyPeer
	ports map[peerKey]map[portKey]bool
	// public marks world peers with a public address (collapse candidates).
	public map[peerKey]bool
	v6     map[peerKey]bool
}

func newPeerRules() *peerRules {
	return &peerRules{
		peers:  map[peerKey]networkingv1.NetworkPolicyPeer{},
		ports:  map[peerKey]map[portKey]bool{},
		public: map[peerKey]bool{},
		v6:     map[peerKey]bool{},
	}
}

func (r *peerRules) add(k peerKey, peer networkingv1.NetworkPolicyPeer, pk portKey) {
	r.peers[k] = peer
	if r.ports[k] == nil {
		r.ports[k] = map[portKey]bool{}
	}
	r.ports[k][pk] = true
}

// entityRules collects, per Cilium entity set, the ports seen.
type entityRules map[string]map[portKey]bool // "host,remote-node" -> ports

func (r entityRules) add(entities []string, pk portKey) {
	k := strings.Join(entities, ",")
	if r[k] == nil {
		r[k] = map[portKey]bool{}
	}
	r[k][pk] = true
}

type workload struct {
	ep            flow.Endpoint
	ingress       *peerRules
	egress        *peerRules
	entityIngress entityRules
	entityEgress  entityRules
	// named is the egress to addresses with a known DNS name.
	named []flow.Flow
	// dns is the egress to pods on a DNS port, by the key it has in egress.
	dns map[peerKey]flow.Endpoint
}

// Result is the output of Generate.
type Result struct {
	Policies *policy.Set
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

	res := &Result{Policies: &policy.Set{}}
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
			w = &workload{
				ep: ep, ingress: newPeerRules(), egress: newPeerRules(),
				entityIngress: entityRules{}, entityEgress: entityRules{},
				dns: map[peerKey]flow.Endpoint{},
			}
			workloads[k] = w
		}
		return w
	}

	add := func(w *workload, peer flow.Endpoint, policyNS string, pk portKey, egress bool, f flow.Flow) {
		if !peer.IsPod() && !peer.IsWorld() {
			if opts.Cilium {
				if egress {
					w.entityEgress.add(ciliumEntities(peer), pk)
				} else {
					w.entityIngress.add(ciliumEntities(peer), pk)
				}
				return
			}
			warn("%s is a special identity (%s); ipBlock may not match it on every CNI (on Cilium it never does: use --cni cilium)",
				peer.IP, strings.Join(peer.Entities, ","))
		}
		k, pp, public, v6, err := peerFor(peer, policyNS, opts)
		if err != nil {
			dir := "ingress"
			if egress {
				dir = "egress"
			}
			warn("skipping %s %s: %v", dir, f, err)
			return
		}
		rules := w.ingress
		if egress {
			rules = w.egress
		}
		rules.add(k, pp, pk)
		if egress && peer.IsPod() && isDNSPort(pk.port) {
			w.dns[k] = peer
		}
		if public {
			rules.public[k] = true
		}
		if v6 {
			rules.v6[k] = true
		}
	}

	if opts.Direction != "" && opts.Direction != "ingress" && opts.Direction != "egress" {
		return nil, fmt.Errorf("invalid direction %q (ingress, egress or empty)", opts.Direction)
	}
	doEgress, doIngress := opts.Direction != "ingress", opts.Direction != "egress"
	for _, f := range flows {
		pk := portKey{port: f.Port, proto: f.Protocol}
		if doEgress && f.Src.IsPod() && include(f.Src.Namespace) {
			w := get(f.Src)
			if opts.Cilium && opts.FQDN && f.Dst.IsWorld() && len(f.Dst.Names) > 0 {
				w.named = append(w.named, f)
			} else {
				add(w, f.Dst, f.Src.Namespace, pk, true, f)
			}
		}
		if doIngress && f.Dst.IsPod() && include(f.Dst.Namespace) {
			add(get(f.Dst), f.Src, f.Dst.Namespace, pk, false, f)
		}
	}

	// toFQDNs only works for pods whose DNS lookups go through Cilium's
	// proxy, which takes a rule for the DNS server. Without one to write,
	// allowing the name would allow nothing: keep the addresses.
	for _, w := range workloads {
		if len(w.named) == 0 || len(w.dns) > 0 {
			continue
		}
		warn("%s: egress to named hosts is allowed by IP, because the traffic given has no DNS lookups from it to a DNS pod, which toFQDNs needs", w.ep)
		for _, f := range w.named {
			add(w, f.Dst, f.Src.Namespace, portKey{port: f.Port, proto: f.Protocol}, true, f)
		}
		w.named = nil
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
			res.Policies.Kubernetes = append(res.Policies.Kubernetes, defaultDeny(ns))
		}
	}

	for _, k := range keys {
		w := workloads[k]
		sel := SelectorLabels(w.ep.Labels)
		if len(sel) == 0 {
			continue
		}
		if opts.CollapseExternal > 0 {
			if n := collapse(w.egress, opts.CollapseExternal); n > 0 {
				warn("%s: egress to %d public addresses collapsed into one internet ipBlock (private ranges excluded); review whether that is intended", w.ep, n)
			}
			if n := collapse(w.ingress, opts.CollapseExternal); n > 0 {
				warn("%s: ingress from %d public addresses collapsed into one internet ipBlock (private ranges excluded); review whether that is intended", w.ep, n)
			}
		}
		// Before workloadPolicy: it takes the DNS rules over.
		fqdn := fqdnPolicy(w, sel, opts, warn)
		if np := workloadPolicy(w, sel, opts); np != nil {
			res.Policies.Kubernetes = append(res.Policies.Kubernetes, *np)
		}
		if cnp := entityPolicy(w, sel, opts); cnp != nil {
			res.Policies.Cilium = append(res.Policies.Cilium, *cnp)
		}
		if fqdn != nil {
			res.Policies.Cilium = append(res.Policies.Cilium, *fqdn)
		}
	}
	return res, nil
}

// ciliumEntities maps an endpoint's identities to the entities to allow.
// Node traffic is "host" from pods on that node and "remote-node" from pods
// elsewhere, so both are allowed: pods move between nodes.
func ciliumEntities(ep flow.Endpoint) []string {
	switch {
	case ep.HasEntity("kube-apiserver"):
		return []string{"kube-apiserver"}
	case ep.HasEntity("ingress"):
		return []string{"ingress"}
	case ep.HasEntity("host"), ep.HasEntity("remote-node"):
		return []string{"host", "remote-node"}
	default:
		out := append([]string(nil), ep.Entities...)
		sort.Strings(out)
		return out
	}
}

// collapse replaces many public peers with one internet block. Returns how
// many peers were collapsed.
func collapse(r *peerRules, threshold int) int {
	var public []peerKey
	for k := range r.public {
		public = append(public, k)
	}
	if len(public) <= threshold {
		return 0
	}
	ports := map[portKey]bool{}
	anyV6, anyV4 := false, false
	for _, k := range public {
		for p := range r.ports[k] {
			ports[p] = true
		}
		if r.v6[k] {
			anyV6 = true
		} else {
			anyV4 = true
		}
		delete(r.peers, k)
		delete(r.ports, k)
		delete(r.public, k)
	}
	// Too many distinct ports for a protocol: allow the whole protocol.
	perProto := map[string]int{}
	for p := range ports {
		perProto[p.proto]++
	}
	merged := map[portKey]bool{}
	for p := range ports {
		if perProto[p.proto] > threshold {
			merged[portKey{proto: p.proto}] = true
		} else {
			merged[p] = true
		}
	}
	if anyV4 {
		k := peerKey("ip/internet-v4")
		r.peers[k] = networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: privateV4}}
		r.ports[k] = merged
	}
	if anyV6 {
		k := peerKey("ip/internet-v6")
		r.peers[k] = networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: "::/0", Except: privateV6}}
		r.ports[k] = merged
	}
	return len(public)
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

func workloadPolicy(w *workload, sel map[string]string, opts Options) *networkingv1.NetworkPolicy {
	types := []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress}
	switch opts.Direction {
	case "ingress":
		types = types[:1]
	case "egress":
		types = types[1:]
	}
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: objectMeta(policyName(w.ep.Workload, opts.NameSuffix), w.ep.Namespace),
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: sel},
			PolicyTypes: types,
		},
	}
	for _, g := range group(w.ingress) {
		np.Spec.Ingress = append(np.Spec.Ingress, networkingv1.NetworkPolicyIngressRule{From: g.peers, Ports: g.ports})
	}
	for _, g := range group(w.egress) {
		np.Spec.Egress = append(np.Spec.Egress, networkingv1.NetworkPolicyEgressRule{To: g.peers, Ports: g.ports})
	}
	// A direction-limited policy without rules would isolate for nothing.
	if opts.Direction != "" && len(np.Spec.Ingress) == 0 && len(np.Spec.Egress) == 0 {
		return nil
	}
	return np
}

// entityPolicy builds the companion CiliumNetworkPolicy, or nil if the
// workload exchanged no traffic with special identities.
func entityPolicy(w *workload, sel map[string]string, opts Options) *policy.CiliumPolicy {
	if len(w.entityIngress) == 0 && len(w.entityEgress) == 0 {
		return nil
	}
	rule := &policy.CiliumRule{EndpointSelector: &metav1.LabelSelector{MatchLabels: sel}}
	for _, g := range groupEntities(w.entityIngress) {
		rule.Ingress = append(rule.Ingress, policy.CiliumIngressRule{FromEntities: g.entities, ToPorts: g.ports})
	}
	for _, g := range groupEntities(w.entityEgress) {
		rule.Egress = append(rule.Egress, policy.CiliumEgressRule{ToEntities: g.entities, ToPorts: g.ports})
	}
	rule.HasIngress, rule.HasEgress = len(rule.Ingress) > 0, len(rule.Egress) > 0
	return &policy.CiliumPolicy{
		APIVersion: "cilium.io/v2",
		Kind:       "CiliumNetworkPolicy",
		Metadata:   objectMeta(policyName(w.ep.Workload, opts.NameSuffix+"-entities"), w.ep.Namespace),
		Spec:       rule,
	}
}

// policyName keeps names DNS-1123 compliant and within 63 chars.
func policyName(workload, suffix string) string {
	tail := "-npadvisor" + suffix
	base := strings.ToLower(workload)
	if len(base)+len(tail) > 63 {
		base = strings.TrimRight(base[:63-len(tail)], "-.")
	}
	return base + tail
}

type rule struct {
	peers []networkingv1.NetworkPolicyPeer
	ports []networkingv1.NetworkPolicyPort
}

// group merges peers that share the exact same port set into one rule, which
// keeps policies short (e.g. every client of :8080 in one rule).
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
				npp := networkingv1.NetworkPolicyPort{Protocol: &proto}
				if p.port != 0 {
					port := intstr.FromInt32(p.port)
					npp.Port = &port
				}
				g.ports = append(g.ports, npp)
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

type entityRule struct {
	entities []string
	ports    []policy.PortRule
}

func groupEntities(r entityRules) []entityRule {
	bySig := map[string]*entityRule{}
	var sigs []string
	keys := make([]string, 0, len(r))
	for k := range r {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ports := sortedPorts(r[k])
		sig := portsSignature(ports)
		g, ok := bySig[sig]
		if !ok {
			g = &entityRule{}
			g.ports = []policy.PortRule{ciliumPorts(ports)}
			bySig[sig] = g
			sigs = append(sigs, sig)
		}
		for _, en := range strings.Split(k, ",") {
			if !contains(g.entities, en) {
				g.entities = append(g.entities, en)
			}
		}
	}
	sort.Strings(sigs)
	out := make([]entityRule, 0, len(sigs))
	for _, s := range sigs {
		sort.Strings(bySig[s].entities)
		out = append(out, *bySig[s])
	}
	return out
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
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
func peerFor(ep flow.Endpoint, policyNS string, opts Options) (k peerKey, peer networkingv1.NetworkPolicyPeer, public, v6 bool, err error) {
	if ep.IsPod() {
		sel := SelectorLabels(ep.Labels)
		if len(sel) == 0 {
			return "", peer, false, false, fmt.Errorf("peer %s has no usable labels", ep)
		}
		peer = networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{MatchLabels: sel}}
		if ep.Namespace != policyNS {
			peer.NamespaceSelector = &metav1.LabelSelector{
				MatchLabels: map[string]string{"kubernetes.io/metadata.name": ep.Namespace},
			}
		}
		return peerKey("pod/" + ep.Key()), peer, false, false, nil
	}
	addr, perr := netip.ParseAddr(ep.IP)
	if perr != nil {
		return "", peer, false, false, fmt.Errorf("external endpoint has invalid IP %q", ep.IP)
	}
	bits := opts.ExternalPrefixLen
	if addr.Is6() {
		bits = opts.ExternalPrefixLen6
	}
	prefix, perr := addr.Prefix(bits)
	if perr != nil {
		return "", peer, false, false, perr
	}
	cidr := prefix.String()
	public = ep.IsWorld() && isPublic(addr)
	return peerKey("ip/" + cidr), networkingv1.NetworkPolicyPeer{IPBlock: &networkingv1.IPBlock{CIDR: cidr}}, public, addr.Is6(), nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isPublic(a netip.Addr) bool {
	return !(a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || cgnat.Contains(a))
}
