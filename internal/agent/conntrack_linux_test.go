//go:build linux

package agent

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ti-mo/conntrack"
)

func flowOf(proto uint8, src, dst string, sport, dport uint16, rsrc string, rsport uint16) *conntrack.Flow {
	var f conntrack.Flow
	f.TupleOrig.Proto.Protocol = proto
	f.TupleOrig.IP.SourceAddress = netip.MustParseAddr(src)
	f.TupleOrig.IP.DestinationAddress = netip.MustParseAddr(dst)
	f.TupleOrig.Proto.SourcePort = sport
	f.TupleOrig.Proto.DestinationPort = dport
	f.TupleReply.Proto.Protocol = proto
	f.TupleReply.IP.SourceAddress = netip.MustParseAddr(rsrc)
	f.TupleReply.IP.DestinationAddress = netip.MustParseAddr(src)
	f.TupleReply.Proto.SourcePort = rsport
	f.TupleReply.Proto.DestinationPort = sport
	return &f
}

func TestToEventServiceConnection(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.FixedZone("BRT", -3*3600))
	// client 10.244.1.5 -> Service 10.96.0.20:80, DNATed to pod 10.244.2.7:8080
	ev, ok := toEvent(flowOf(6, "10.244.1.5", "10.96.0.20", 40000, 80, "10.244.2.7", 8080), now)
	if !ok {
		t.Fatal("TCP flow was dropped")
	}
	want := Event{
		Time: now.UTC(), Proto: "TCP",
		Src: "10.244.1.5", SrcPort: 40000,
		Dst: "10.96.0.20", DstPort: 80,
		ReplySrc: "10.244.2.7", ReplySrcPort: 8080,
	}
	if ev != want {
		t.Fatalf("got %+v\nwant %+v", ev, want)
	}
}

func TestToEventProtocols(t *testing.T) {
	for proto, name := range map[uint8]string{6: "TCP", 17: "UDP", 132: "SCTP"} {
		ev, ok := toEvent(flowOf(proto, "10.0.0.1", "10.0.0.2", 1, 2, "10.0.0.2", 2), time.Now())
		if !ok || ev.Proto != name {
			t.Errorf("protocol %d: got %q ok=%v, want %q", proto, ev.Proto, ok, name)
		}
	}
	// ICMP (1) and anything else has no ports to build a policy from.
	if _, ok := toEvent(flowOf(1, "10.0.0.1", "10.0.0.2", 0, 0, "10.0.0.2", 0), time.Now()); ok {
		t.Error("ICMP flow should be skipped")
	}
}

func TestToEventSkipsLoopback(t *testing.T) {
	for _, c := range [][2]string{{"127.0.0.1", "10.0.0.2"}, {"10.0.0.1", "127.0.0.1"}, {"::1", "::1"}} {
		if _, ok := toEvent(flowOf(6, c[0], c[1], 1, 2, c[1], 2), time.Now()); ok {
			t.Errorf("%s -> %s: loopback flow should be skipped", c[0], c[1])
		}
	}
}

func TestToEventUnmapsIPv4InIPv6(t *testing.T) {
	ev, ok := toEvent(flowOf(6, "::ffff:10.0.0.1", "::ffff:10.0.0.2", 1, 2, "::ffff:10.0.0.3", 3), time.Now())
	if !ok {
		t.Fatal("flow was dropped")
	}
	if ev.Src != "10.0.0.1" || ev.Dst != "10.0.0.2" || ev.ReplySrc != "10.0.0.3" {
		t.Fatalf("addresses not unmapped: %+v", ev)
	}
}

func TestToEventInvalidAddress(t *testing.T) {
	f := flowOf(6, "10.0.0.1", "10.0.0.2", 1, 2, "10.0.0.2", 2)
	f.TupleOrig.IP.DestinationAddress = netip.Addr{}
	if _, ok := toEvent(f, time.Now()); ok {
		t.Fatal("flow without a destination should be skipped")
	}
}
