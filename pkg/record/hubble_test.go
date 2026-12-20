package record

import (
	"testing"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func hubblePod(ns, pod, workload, kind string, labels ...string) *flowpb.Endpoint {
	ep := &flowpb.Endpoint{Namespace: ns, PodName: pod, Labels: labels}
	if workload != "" {
		ep.Workloads = []*flowpb.Workload{{Name: workload, Kind: kind}}
	}
	return ep
}

func tcpFlow(src, dst *flowpb.Endpoint, srcIP, dstIP string, dport uint32, flags *flowpb.TCPFlags) *flowpb.Flow {
	return &flowpb.Flow{
		Time:        timestamppb.New(time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)),
		Type:        flowpb.FlowType_L3_L4,
		Verdict:     flowpb.Verdict_FORWARDED,
		IP:          &flowpb.IP{Source: srcIP, Destination: dstIP},
		L4:          &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{SourcePort: 40000, DestinationPort: dport, Flags: flags}}},
		Source:      src,
		Destination: dst,
	}
}

var syn = &flowpb.TCPFlags{SYN: true}

func TestConvertPodToPod(t *testing.T) {
	src := hubblePod("streaming", "radarr-64f7958766-jflv5", "radarr", "Deployment",
		"k8s:app.kubernetes.io/name=radarr",
		"k8s:io.kubernetes.pod.namespace=streaming",
		"k8s:io.cilium.k8s.namespace.labels.team=media",
		"k8s:io.cilium.k8s.policy.serviceaccount=default")
	dst := hubblePod("streaming", "qbittorrent-7d8-abc", "qbittorrent", "Deployment", "k8s:app.kubernetes.io/name=qbittorrent")
	f, reason := ConvertHubble(tcpFlow(src, dst, "10.42.0.5", "10.42.1.7", 8080, syn), false)
	if reason != SkipNone {
		t.Fatalf("skipped: %s", reason)
	}
	if f.Src.Workload != "radarr" || f.Src.WorkloadKind != "Deployment" || f.Src.PodName != "radarr-64f7958766-jflv5" {
		t.Errorf("bad source workload: %+v", f.Src)
	}
	if len(f.Src.Labels) != 1 || f.Src.Labels["app.kubernetes.io/name"] != "radarr" {
		t.Errorf("Cilium bookkeeping labels should be stripped, got %v", f.Src.Labels)
	}
	if f.Src.NamespaceLabels["team"] != "media" {
		t.Errorf("namespace labels not extracted: %v", f.Src.NamespaceLabels)
	}
	if f.Port != 8080 || f.Protocol != "TCP" || f.Dst.Workload != "qbittorrent" {
		t.Errorf("unexpected flow %s", f)
	}
}

func TestConvertSkips(t *testing.T) {
	a := hubblePod("a", "a-1", "a", "Deployment", "k8s:app=a")
	b := hubblePod("b", "b-1", "b", "Deployment", "k8s:app=b")
	host := &flowpb.Endpoint{Labels: []string{"reserved:host"}}
	health := &flowpb.Endpoint{Labels: []string{"reserved:health"}}

	dropped := tcpFlow(a, b, "10.0.0.1", "10.0.0.2", 80, syn)
	dropped.Verdict = flowpb.Verdict_DROPPED

	udpReply := tcpFlow(a, b, "10.0.0.1", "10.0.0.2", 53, nil)
	udpReply.L4 = &flowpb.Layer4{Protocol: &flowpb.Layer4_UDP{UDP: &flowpb.UDP{SourcePort: 53, DestinationPort: 40000}}}
	udpReply.IsReply = wrapperspb.Bool(true)

	icmp := tcpFlow(a, b, "10.0.0.1", "10.0.0.2", 0, nil)
	icmp.L4 = &flowpb.Layer4{Protocol: &flowpb.Layer4_ICMPv4{ICMPv4: &flowpb.ICMPv4{}}}

	tests := []struct {
		name string
		f    *flowpb.Flow
		want SkipReason
	}{
		{"syn-ack is the reply", tcpFlow(b, a, "10.0.0.2", "10.0.0.1", 40000, &flowpb.TCPFlags{SYN: true, ACK: true}), SkipReply},
		{"mid-connection ack", tcpFlow(a, b, "10.0.0.1", "10.0.0.2", 80, &flowpb.TCPFlags{ACK: true, PSH: true}), SkipReply},
		{"udp reply", udpReply, SkipReply},
		{"dropped", dropped, SkipDropped},
		{"kubelet probe from host", tcpFlow(host, b, "10.42.0.1", "10.0.0.2", 8080, syn), SkipHostIngress},
		{"health checks", tcpFlow(health, b, "10.42.0.9", "10.0.0.2", 4240, syn), SkipReserved},
		{"icmp", icmp, SkipNoPort},
	}
	for _, tt := range tests {
		if _, got := ConvertHubble(tt.f, false); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
	if _, got := ConvertHubble(dropped, true); got != SkipNone {
		t.Errorf("dropped with includeDropped: got %q", got)
	}
}

func TestConvertEntities(t *testing.T) {
	web := hubblePod("homepage", "homepage-1", "homepage", "Deployment", "k8s:app=homepage")
	gw := &flowpb.Endpoint{Labels: []string{"reserved:ingress"}}
	f, reason := ConvertHubble(tcpFlow(gw, web, "10.42.1.10", "10.42.1.20", 3000, syn), false)
	if reason != SkipNone {
		t.Fatalf("skipped: %s", reason)
	}
	if f.Src.IsPod() || f.Src.IsWorld() || !f.Src.HasEntity("ingress") {
		t.Fatalf("gateway should be a non-world ingress entity, got %+v", f.Src)
	}

	apiserver := &flowpb.Endpoint{Labels: []string{"reserved:kube-apiserver", "reserved:remote-node"}}
	f, _ = ConvertHubble(tcpFlow(web, apiserver, "10.42.1.20", "192.168.15.10", 6443, syn), false)
	if !f.Dst.HasEntity("kube-apiserver") || !f.Dst.HasEntity("remote-node") {
		t.Fatalf("apiserver entities lost: %+v", f.Dst)
	}

	world := &flowpb.Endpoint{Labels: []string{"reserved:world"}}
	f, _ = ConvertHubble(tcpFlow(web, world, "10.42.1.20", "1.1.1.1", 443, syn), false)
	if !f.Dst.IsWorld() || len(f.Dst.Entities) != 0 {
		t.Fatalf("plain world should have no entities: %+v", f.Dst)
	}
}

func TestAggregatorMergesObservations(t *testing.T) {
	agg := flow.NewAggregator()
	t0 := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	src := flow.Endpoint{Kind: flow.KindPod, Namespace: "a", Workload: "a"}
	dst := flow.Endpoint{Kind: flow.KindPod, Namespace: "b", Workload: "b"}
	for i := 0; i < 3; i++ {
		ts := t0.Add(time.Duration(i) * time.Minute)
		agg.Add(flow.Flow{Src: src, Dst: dst, Port: 80, Protocol: "TCP", FirstSeen: ts, LastSeen: ts})
	}
	agg.Add(flow.Flow{Src: src, Dst: dst, Port: 443, Protocol: "TCP"})
	fl := agg.Flows()
	if len(fl) != 2 {
		t.Fatalf("got %d flows, want 2", len(fl))
	}
	if fl[0].Port != 80 || fl[0].Count != 3 || !fl[0].FirstSeen.Equal(t0) || !fl[0].LastSeen.Equal(t0.Add(2*time.Minute)) {
		t.Fatalf("bad aggregate %+v", fl[0])
	}
}
