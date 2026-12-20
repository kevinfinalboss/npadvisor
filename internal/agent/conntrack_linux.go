//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/ti-mo/conntrack"
	"github.com/ti-mo/netfilter"
)

var protoNames = map[uint8]string{6: "TCP", 17: "UDP", 132: "SCTP"}

// RunConntrack streams new connections (and, with existing, the ones already
// in the table) to w until ctx is done.
func RunConntrack(ctx context.Context, w io.Writer, existing bool) error {
	var mu sync.Mutex
	enc := json.NewEncoder(w)
	emit := func(v any) {
		mu.Lock()
		defer mu.Unlock()
		_ = enc.Encode(v)
	}
	node := os.Getenv("NODE_NAME")

	listener, err := conntrack.Dial(nil)
	if err != nil {
		emit(Hello{Agent: "conntrack", Node: node, Error: err.Error()})
		return fmt.Errorf("open conntrack netlink socket (needs hostNetwork and CAP_NET_ADMIN): %w", err)
	}
	defer listener.Close()
	// A big buffer and no ENOBUFS errors: under load we'd rather lose a few
	// events than stop listening.
	_ = listener.SetReadBuffer(16 << 20)
	_ = listener.SetOption(netlink.NoENOBUFS, true)

	events := make(chan conntrack.Event, 4096)
	errCh, err := listener.Listen(events, 2, []netfilter.NetlinkGroup{netfilter.GroupCTNew})
	if err != nil {
		emit(Hello{Agent: "conntrack", Node: node, Error: err.Error()})
		return fmt.Errorf("subscribe to conntrack events: %w", err)
	}
	emit(Hello{Agent: "conntrack", Node: node})

	if existing {
		dumper, err := conntrack.Dial(nil)
		if err == nil {
			flows, err := dumper.Dump(nil)
			dumper.Close()
			if err == nil {
				now := time.Now()
				for i := range flows {
					if ev, ok := toEvent(&flows[i], now); ok {
						ev.Existing = true
						emit(ev)
					}
				}
			} else {
				fmt.Fprintln(os.Stderr, "conntrack dump:", err)
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errCh:
			return fmt.Errorf("conntrack listener: %w", err)
		case ev := <-events:
			if ev.Flow == nil || ev.Type != conntrack.EventNew {
				continue
			}
			if e, ok := toEvent(ev.Flow, time.Now()); ok {
				emit(e)
			}
		}
	}
}

func toEvent(f *conntrack.Flow, now time.Time) (Event, bool) {
	proto, ok := protoNames[f.TupleOrig.Proto.Protocol]
	if !ok {
		return Event{}, false
	}
	src, dst := f.TupleOrig.IP.SourceAddress, f.TupleOrig.IP.DestinationAddress
	if !src.IsValid() || !dst.IsValid() || src.IsLoopback() || dst.IsLoopback() {
		return Event{}, false
	}
	rsrc := f.TupleReply.IP.SourceAddress
	return Event{
		Time:         now.UTC(),
		Proto:        proto,
		Src:          unmap(src),
		SrcPort:      f.TupleOrig.Proto.SourcePort,
		Dst:          unmap(dst),
		DstPort:      f.TupleOrig.Proto.DestinationPort,
		ReplySrc:     unmap(rsrc),
		ReplySrcPort: f.TupleReply.Proto.SourcePort,
	}, true
}

func unmap(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.Unmap().String()
}
