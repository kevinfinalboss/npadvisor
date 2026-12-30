package policy

import (
	"encoding/json"
	"fmt"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Tier says when an admin policy is evaluated relative to NetworkPolicies.
type Tier string

const (
	// TierAdmin is evaluated before NetworkPolicies, which can't override it.
	TierAdmin Tier = "Admin"
	// TierBaseline only applies to pods no NetworkPolicy isolates.
	TierBaseline Tier = "Baseline"
)

// Action is what an admin rule does with the traffic it matches.
type Action string

const (
	ActionAllow Action = "Allow" // "Accept" in ClusterNetworkPolicy
	ActionDeny  Action = "Deny"
	ActionPass  Action = "Pass" // skip the rest of the tier
)

// AdminPolicy is a cluster-scoped policy of policy.networking.k8s.io in one
// common form: AdminNetworkPolicy and BaselineAdminNetworkPolicy (v1alpha1),
// or ClusterNetworkPolicy, which replaced both (v1alpha2 and later).
type AdminPolicy struct {
	Kind     string
	Metadata metav1.ObjectMeta
	Tier     Tier
	// Priority orders policies within the tier; lower goes first.
	Priority int32
	Subject  AdminPeer
	Ingress  []AdminRule
	Egress   []AdminRule
}

// Name is how reports refer to the policy, e.g. "ClusterNetworkPolicy/deny-db".
func (p *AdminPolicy) Name() string { return p.Kind + "/" + p.Metadata.Name }

// AdminRule is one rule. Rules are ordered: the first match decides.
type AdminRule struct {
	Action Action
	Peers  []AdminPeer
	Ports  []AdminPort // empty: every port
}

// AdminPeer selects one side of a connection. Exactly one field is set; none
// means a selector this version doesn't know.
type AdminPeer struct {
	Namespaces  *metav1.LabelSelector `json:"namespaces,omitempty"`
	Pods        *NamespacedPod        `json:"pods,omitempty"`
	Nodes       *metav1.LabelSelector `json:"nodes,omitempty"`
	Networks    []string              `json:"networks,omitempty"`
	DomainNames []string              `json:"domainNames,omitempty"`
}

// Known reports whether the peer uses a selector npadvisor understands.
func (p AdminPeer) Known() bool {
	return p.Namespaces != nil || p.Pods != nil || p.Nodes != nil || len(p.Networks) > 0 || len(p.DomainNames) > 0
}

// NamespacedPod selects pods by namespace and pod labels, both required.
type NamespacedPod struct {
	NamespaceSelector metav1.LabelSelector `json:"namespaceSelector"`
	PodSelector       metav1.LabelSelector `json:"podSelector"`
}

// AdminPort is a port, a range (EndPort set), a whole protocol (Port 0) or a
// named port (Name set, any protocol).
type AdminPort struct {
	Protocol string
	Port     int32
	EndPort  int32
	Name     string
}

// The wire format, wide enough for the three kinds.
type rawAdminPolicy struct {
	Kind     string            `json:"kind"`
	Metadata metav1.ObjectMeta `json:"metadata"`
	Spec     struct {
		Tier     Tier           `json:"tier"`
		Priority int32          `json:"priority"`
		Subject  AdminPeer      `json:"subject"`
		Ingress  []rawAdminRule `json:"ingress"`
		Egress   []rawAdminRule `json:"egress"`
	} `json:"spec"`
}

type rawAdminRule struct {
	Action string      `json:"action"`
	From   []AdminPeer `json:"from"`
	To     []AdminPeer `json:"to"`
	// v1alpha1 (AdminNetworkPolicy, BaselineAdminNetworkPolicy)
	Ports []struct {
		PortNumber *struct {
			Protocol string `json:"protocol"`
			Port     int32  `json:"port"`
		} `json:"portNumber"`
		NamedPort string `json:"namedPort"`
		PortRange *struct {
			Protocol string `json:"protocol"`
			Start    int32  `json:"start"`
			End      int32  `json:"end"`
		} `json:"portRange"`
	} `json:"ports"`
	// v1alpha2 and later (ClusterNetworkPolicy)
	Protocols []struct {
		TCP                  *rawAdminProtocol `json:"tcp"`
		UDP                  *rawAdminProtocol `json:"udp"`
		SCTP                 *rawAdminProtocol `json:"sctp"`
		DestinationNamedPort string            `json:"destinationNamedPort"`
	} `json:"protocols"`
}

type rawAdminProtocol struct {
	DestinationPort *struct {
		Number int32 `json:"number"`
		Range  *struct {
			Start int32 `json:"start"`
			End   int32 `json:"end"`
		} `json:"range"`
	} `json:"destinationPort"`
}

// decodeAdmin returns nil for a same-named kind of another API group (Antrea
// has its own ClusterNetworkPolicy).
func decodeAdmin(js []byte) (*AdminPolicy, error) {
	var gv struct {
		APIVersion string `json:"apiVersion"`
	}
	if err := json.Unmarshal(js, &gv); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(gv.APIVersion, "policy.networking.k8s.io/") {
		return nil, nil
	}
	var raw rawAdminPolicy
	if err := json.Unmarshal(js, &raw); err != nil {
		return nil, err
	}
	p := &AdminPolicy{
		Kind:     raw.Kind,
		Metadata: raw.Metadata,
		Tier:     raw.Spec.Tier,
		Priority: raw.Spec.Priority,
		Subject:  raw.Spec.Subject,
	}
	switch p.Kind {
	case "AdminNetworkPolicy":
		p.Tier = TierAdmin
	case "BaselineAdminNetworkPolicy":
		p.Tier = TierBaseline
	}
	if p.Tier != TierAdmin && p.Tier != TierBaseline {
		return nil, fmt.Errorf("%s: unknown tier %q (Admin, Baseline)", p.Name(), p.Tier)
	}
	if p.Subject.Namespaces == nil && p.Subject.Pods == nil {
		return nil, fmt.Errorf("%s: subject needs namespaces or pods", p.Name())
	}
	var err error
	if p.Ingress, err = adminRules(raw.Spec.Ingress, false); err != nil {
		return nil, fmt.Errorf("%s: ingress %w", p.Name(), err)
	}
	if p.Egress, err = adminRules(raw.Spec.Egress, true); err != nil {
		return nil, fmt.Errorf("%s: egress %w", p.Name(), err)
	}
	return p, nil
}

func adminRules(raw []rawAdminRule, egress bool) ([]AdminRule, error) {
	var out []AdminRule
	for i, r := range raw {
		rule := AdminRule{Action: Action(r.Action), Peers: r.From}
		if egress {
			rule.Peers = r.To
		}
		switch r.Action {
		case "Accept":
			rule.Action = ActionAllow
		case "Allow", "Deny", "Pass":
		default:
			return nil, fmt.Errorf("rule %d: unknown action %q", i+1, r.Action)
		}
		for _, p := range r.Ports {
			switch {
			case p.PortNumber != nil:
				rule.Ports = append(rule.Ports, AdminPort{Protocol: orTCP(p.PortNumber.Protocol), Port: p.PortNumber.Port})
			case p.PortRange != nil:
				rule.Ports = append(rule.Ports, AdminPort{Protocol: orTCP(p.PortRange.Protocol), Port: p.PortRange.Start, EndPort: p.PortRange.End})
			case p.NamedPort != "":
				rule.Ports = append(rule.Ports, AdminPort{Name: p.NamedPort})
			default:
				return nil, fmt.Errorf("rule %d: port %d has no portNumber, portRange or namedPort", i+1, len(rule.Ports)+1)
			}
		}
		for _, p := range r.Protocols {
			var port AdminPort
			var proto *rawAdminProtocol
			switch {
			case p.TCP != nil:
				port.Protocol, proto = "TCP", p.TCP
			case p.UDP != nil:
				port.Protocol, proto = "UDP", p.UDP
			case p.SCTP != nil:
				port.Protocol, proto = "SCTP", p.SCTP
			case p.DestinationNamedPort != "":
				port.Name = p.DestinationNamedPort
			default:
				return nil, fmt.Errorf("rule %d: protocol %d has no tcp, udp, sctp or destinationNamedPort", i+1, len(rule.Ports)+1)
			}
			if proto != nil && proto.DestinationPort != nil {
				port.Port = proto.DestinationPort.Number
				if rg := proto.DestinationPort.Range; rg != nil {
					port.Port, port.EndPort = rg.Start, rg.End
				}
			}
			rule.Ports = append(rule.Ports, port)
		}
		out = append(out, rule)
	}
	return out, nil
}

func orTCP(proto string) string {
	if proto == "" {
		return "TCP"
	}
	return proto
}
