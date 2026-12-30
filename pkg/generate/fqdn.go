package generate

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// isDNSPort: 53, and 5353 where the DNS pods listen on it (OpenShift).
func isDNSPort(port int32) bool { return port == 53 || port == 5353 }

// fqdnPolicy builds the CiliumNetworkPolicy that allows a workload's egress
// by DNS name, or nil if it has none. The policy also takes over the
// workload's DNS rules, to send its lookups through Cilium's DNS proxy.
func fqdnPolicy(w *workload, sel map[string]string, opts Options, warn func(string, ...any)) *policy.CiliumPolicy {
	if len(w.named) == 0 {
		return nil
	}
	rule := &policy.CiliumRule{EndpointSelector: &metav1.LabelSelector{MatchLabels: sel}, HasEgress: true}

	servers := make([]peerKey, 0, len(w.dns))
	for k := range w.dns {
		servers = append(servers, k)
	}
	slices.Sort(servers)
	for _, k := range servers {
		lookups := map[portKey]bool{}
		for p := range w.egress.ports[k] {
			if isDNSPort(p.port) {
				lookups[p] = true
				delete(w.egress.ports[k], p)
			}
		}
		if len(w.egress.ports[k]) == 0 {
			delete(w.egress.ports, k)
			delete(w.egress.peers, k)
		}
		server := w.dns[k]
		labels := map[string]string{}
		for lk, v := range SelectorLabels(server.Labels) {
			labels[lk] = v
		}
		if server.Namespace != w.ep.Namespace {
			labels["k8s:io.kubernetes.pod.namespace"] = server.Namespace
		}
		ports := ciliumPorts(sortedPorts(lookups))
		ports.Rules = policy.AllDNS
		rule.Egress = append(rule.Egress, policy.CiliumEgressRule{
			ToEndpoints: []metav1.LabelSelector{{MatchLabels: labels}},
			ToPorts:     []policy.PortRule{ports},
		})
	}

	// One rule per set of ports, like group.
	portsOf := map[string]map[portKey]bool{}
	for _, f := range w.named {
		if len(f.Dst.Names) > 1 {
			warn("%s: %s was resolved from several names, and the traffic doesn't tell which one was meant; all are allowed: %s",
				w.ep, f.Dst.IP, strings.Join(f.Dst.Names, ", "))
		}
		for _, n := range f.Dst.Names {
			if portsOf[n] == nil {
				portsOf[n] = map[portKey]bool{}
			}
			portsOf[n][portKey{port: f.Port, proto: f.Protocol}] = true
		}
	}
	names := make([]string, 0, len(portsOf))
	for n := range portsOf {
		names = append(names, n)
	}
	sort.Strings(names)
	bySig := map[string]*policy.CiliumEgressRule{}
	var sigs []string
	for _, n := range names {
		ports := sortedPorts(portsOf[n])
		sig := portsSignature(ports)
		if bySig[sig] == nil {
			bySig[sig] = &policy.CiliumEgressRule{ToPorts: []policy.PortRule{ciliumPorts(ports)}}
			sigs = append(sigs, sig)
		}
		bySig[sig].ToFQDNs = append(bySig[sig].ToFQDNs, policy.FQDNSelector{MatchName: n})
	}
	sort.Strings(sigs)
	for _, s := range sigs {
		rule.Egress = append(rule.Egress, *bySig[s])
	}
	return &policy.CiliumPolicy{
		APIVersion: "cilium.io/v2",
		Kind:       "CiliumNetworkPolicy",
		Metadata:   objectMeta(policyName(w.ep.Workload, opts.NameSuffix+"-fqdn"), w.ep.Namespace),
		Spec:       rule,
	}
}

func ciliumPorts(ports []portKey) policy.PortRule {
	var pr policy.PortRule
	for _, p := range ports {
		pp := policy.PortProtocol{Protocol: p.proto}
		if p.port != 0 {
			pp.Port = strconv.Itoa(int(p.port))
		}
		pr.Ports = append(pr.Ports, pp)
	}
	return pr
}
