package record

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// SkipReason explains why an observed Hubble flow was not recorded.
type SkipReason string

const (
	SkipNone        SkipReason = ""
	SkipNotL4       SkipReason = "not an L3/L4 flow"
	SkipReply       SkipReason = "reply or mid-connection packet"
	SkipDropped     SkipReason = "dropped by current policy"
	SkipHostIngress SkipReason = "from the local node (kubelet probes etc.), always allowed"
	SkipReserved    SkipReason = "Cilium-internal endpoint (health, init, unmanaged)"
	SkipNoPort      SkipReason = "protocol without ports (ICMP etc.)"
	SkipNamespace   SkipReason = "outside the requested namespaces"
)

// HubbleOptions configure the Hubble source.
type HubbleOptions struct {
	// Addr is the Hubble Relay gRPC address (host:port).
	Addr string
	// Namespaces limits recording to flows with a pod in one of these
	// namespaces on either side. Empty records everything.
	Namespaces []string
	// IncludeDropped also records flows the current policies drop.
	IncludeDropped bool
}

// HubbleSource streams flows from Hubble Relay.
type HubbleSource struct {
	opts HubbleOptions
}

// NewHubbleSource returns a source reading from Hubble Relay.
func NewHubbleSource(opts HubbleOptions) *HubbleSource { return &HubbleSource{opts: opts} }

// Stats counts what happened to the flows seen during a recording.
type Stats struct {
	Seen     int64
	Recorded int64
	Skipped  map[SkipReason]int64
}

func (s *Stats) skip(r SkipReason) {
	if s.Skipped == nil {
		s.Skipped = map[SkipReason]int64{}
	}
	s.Skipped[r]++
}

// Run follows the flow stream until ctx is done, adding connection
// initiations to agg. Returns the stats; a cancelled ctx is not an error.
func (h *HubbleSource) Run(ctx context.Context, agg *flow.Aggregator, stats *Stats) error {
	conn, err := grpc.NewClient(h.opts.Addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("connect to hubble relay %s: %w", h.opts.Addr, err)
	}
	defer conn.Close()

	client := observerpb.NewObserverClient(conn)
	req := &observerpb.GetFlowsRequest{
		Follow:    true,
		Since:     timestamppb.Now(),
		Whitelist: h.filters(),
	}
	stream, err := client.GetFlows(ctx, req)
	if err != nil {
		return fmt.Errorf("hubble GetFlows: %w", err)
	}
	for {
		resp, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil || status.Code(err) == codes.Canceled {
				return nil
			}
			return fmt.Errorf("hubble stream: %w", err)
		}
		hf := resp.GetFlow()
		if hf == nil {
			continue // node status / lost-events notifications
		}
		stats.Seen++
		f, reason := ConvertHubble(hf, h.opts.IncludeDropped)
		if reason == SkipNone && !inNamespaces(f, h.opts.Namespaces) {
			reason = SkipNamespace
		}
		if reason != SkipNone {
			stats.skip(reason)
			continue
		}
		stats.Recorded++
		agg.Add(f)
	}
}

// filters narrows the stream server-side: L3/L4 trace and drop events only,
// and only the requested namespaces (either side).
func (h *HubbleSource) filters() []*flowpb.FlowFilter {
	verdicts := []flowpb.Verdict{flowpb.Verdict_FORWARDED}
	if h.opts.IncludeDropped {
		verdicts = append(verdicts, flowpb.Verdict_DROPPED)
	}
	base := func() *flowpb.FlowFilter {
		return &flowpb.FlowFilter{Verdict: verdicts}
	}
	if len(h.opts.Namespaces) == 0 {
		return []*flowpb.FlowFilter{base()}
	}
	var prefixes []string
	for _, ns := range h.opts.Namespaces {
		prefixes = append(prefixes, ns+"/")
	}
	src, dst := base(), base()
	src.SourcePod = prefixes
	dst.DestinationPod = prefixes
	return []*flowpb.FlowFilter{src, dst} // filters in a whitelist are OR-ed
}

func inNamespaces(f flow.Flow, nss []string) bool {
	if len(nss) == 0 {
		return true
	}
	for _, ns := range nss {
		if (f.Src.IsPod() && f.Src.Namespace == ns) || (f.Dst.IsPod() && f.Dst.Namespace == ns) {
			return true
		}
	}
	return false
}

// ConvertHubble turns a Hubble flow into a connection observation, or says
// why it should be skipped. Only connection initiations are kept, so each
// connection is recorded once, client -> server.
func ConvertHubble(hf *flowpb.Flow, includeDropped bool) (flow.Flow, SkipReason) {
	if hf.GetType() != flowpb.FlowType_L3_L4 || hf.GetL4() == nil || hf.GetIP() == nil {
		return flow.Flow{}, SkipNotL4
	}
	if hf.GetVerdict() == flowpb.Verdict_DROPPED && !includeDropped {
		return flow.Flow{}, SkipDropped
	}
	if hf.GetVerdict() != flowpb.Verdict_FORWARDED && hf.GetVerdict() != flowpb.Verdict_DROPPED {
		return flow.Flow{}, SkipNotL4
	}

	var (
		port  uint32
		proto string
	)
	l4 := hf.GetL4()
	switch {
	case l4.GetTCP() != nil:
		t := l4.GetTCP()
		fl := t.GetFlags()
		// A connection starts with SYN without ACK. Anything else is either
		// the reply direction or the middle of an existing connection.
		if fl == nil || !fl.GetSYN() || fl.GetACK() {
			return flow.Flow{}, SkipReply
		}
		port, proto = t.GetDestinationPort(), "TCP"
	case l4.GetUDP() != nil:
		if isReply(hf) {
			return flow.Flow{}, SkipReply
		}
		port, proto = l4.GetUDP().GetDestinationPort(), "UDP"
	case l4.GetSCTP() != nil:
		if isReply(hf) {
			return flow.Flow{}, SkipReply
		}
		port, proto = l4.GetSCTP().GetDestinationPort(), "SCTP"
	default:
		return flow.Flow{}, SkipNoPort
	}

	src, srcKind := convertEndpoint(hf.GetSource(), hf.GetIP().GetSource())
	dst, dstKind := convertEndpoint(hf.GetDestination(), hf.GetIP().GetDestination())
	if srcKind == epInternal || dstKind == epInternal {
		return flow.Flow{}, SkipReserved
	}
	if srcKind == epHost && dst.IsPod() {
		return flow.Flow{}, SkipHostIngress
	}
	if !src.IsPod() && !dst.IsPod() {
		return flow.Flow{}, SkipReserved // node <-> world, not ours to police
	}

	if dst.IsWorld() {
		dst.Names = dnsNames(hf.GetDestinationNames())
	}

	ts := hf.GetTime().AsTime()
	return flow.Flow{
		Src:       src,
		Dst:       dst,
		Port:      int32(port),
		Protocol:  proto,
		Count:     1,
		FirstSeen: ts,
		LastSeen:  ts,
	}, SkipNone
}

// dnsNames normalizes the names Cilium resolved an address from.
func dnsNames(names []string) []string {
	var out []string
	for _, n := range names {
		if n = strings.TrimSuffix(strings.ToLower(n), "."); n != "" {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// isReply uses Hubble's connection tracking when it knows, and otherwise
// falls back to the legacy Reply field.
func isReply(hf *flowpb.Flow) bool {
	if r := hf.GetIsReply(); r != nil {
		return r.GetValue()
	}
	return hf.GetReply() //nolint:staticcheck // fallback for Hubble versions that don't set IsReply
}

type epKind int

const (
	epPod epKind = iota
	epExternal
	epHost     // the node the flow was observed on
	epInternal // health, init, unmanaged: skip
)

const (
	k8sPrefix      = "k8s:"
	nsLabelPrefix  = "io.cilium.k8s.namespace.labels."
	podNSLabel     = "io.kubernetes.pod.namespace"
	ciliumKeyStart = "io.cilium."
)

func convertEndpoint(ep *flowpb.Endpoint, ip string) (flow.Endpoint, epKind) {
	reserved := map[string]bool{}
	podLabels := map[string]string{}
	nsLabels := map[string]string{}
	for _, l := range ep.GetLabels() {
		if r, ok := strings.CutPrefix(l, "reserved:"); ok {
			reserved[r] = true
			continue
		}
		kv, ok := strings.CutPrefix(l, k8sPrefix)
		if !ok {
			continue
		}
		k, v, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(k, nsLabelPrefix):
			nsLabels[strings.TrimPrefix(k, nsLabelPrefix)] = v
		case k == podNSLabel, strings.HasPrefix(k, ciliumKeyStart):
			// Cilium bookkeeping, not real pod labels.
		default:
			podLabels[k] = v
		}
	}
	switch {
	case reserved["health"], reserved["init"], reserved["unmanaged"]:
		return flow.Endpoint{}, epInternal
	case reserved["host"]:
		return flow.Endpoint{Kind: flow.KindExternal, IP: ip, Entities: entities(reserved)}, epHost
	}
	if ep.GetNamespace() == "" || ep.GetPodName() == "" {
		// world, remote-node, kube-apiserver, ingress, cidr/fqdn identities.
		return flow.Endpoint{Kind: flow.KindExternal, IP: ip, Entities: entities(reserved)}, epExternal
	}

	name, kind := ep.GetPodName(), "Pod"
	if ws := ep.GetWorkloads(); len(ws) > 0 && ws[0].GetName() != "" {
		name, kind = ws[0].GetName(), ws[0].GetKind()
	}
	out := flow.Endpoint{
		Kind:         flow.KindPod,
		IP:           ip,
		Namespace:    ep.GetNamespace(),
		Workload:     name,
		WorkloadKind: kind,
		PodName:      ep.GetPodName(),
	}
	if len(podLabels) > 0 {
		out.Labels = podLabels
	}
	if len(nsLabels) > 0 {
		out.NamespaceLabels = nsLabels
	}
	return out, epPod
}

// entities lists the reserved identities of an endpoint, leaving out plain
// "world" (the default for an external address).
func entities(reserved map[string]bool) []string {
	var out []string
	for r := range reserved {
		if r != "world" && r != "world-ipv4" && r != "world-ipv6" {
			out = append(out, r)
		}
	}
	sort.Strings(out)
	return out
}
