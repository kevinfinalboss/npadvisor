package flow

import (
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"
)

type aggKey struct {
	src, dst string
	port     int32
	proto    string
}

// Aggregator folds individual connection observations into one flow per
// (source workload, destination workload, port, protocol). Safe for
// concurrent use.
type Aggregator struct {
	mu    sync.Mutex
	flows map[aggKey]*Flow
}

// NewAggregator returns an empty aggregator.
func NewAggregator() *Aggregator {
	return &Aggregator{flows: map[aggKey]*Flow{}}
}

// Add records one observed connection.
func (a *Aggregator) Add(f Flow) {
	if f.Count == 0 {
		f.Count = 1
	}
	k := aggKey{src: f.Src.Key(), dst: f.Dst.Key(), port: f.Port, proto: f.Protocol}
	a.mu.Lock()
	defer a.mu.Unlock()
	cur, ok := a.flows[k]
	if !ok {
		cp := f
		a.flows[k] = &cp
		return
	}
	cur.Count += f.Count
	if !f.FirstSeen.IsZero() && (cur.FirstSeen.IsZero() || f.FirstSeen.Before(cur.FirstSeen)) {
		cur.FirstSeen = f.FirstSeen
	}
	if f.LastSeen.After(cur.LastSeen) {
		cur.LastSeen = f.LastSeen
	}
	// Keep the IP of an external peer stable (first seen) but fill gaps.
	mergeEndpoint(&cur.Src, f.Src)
	mergeEndpoint(&cur.Dst, f.Dst)
}

func mergeEndpoint(dst *Endpoint, src Endpoint) {
	if dst.IP == "" {
		dst.IP = src.IP
	}
	if dst.PodName == "" {
		dst.PodName = src.PodName
	}
	if dst.WorkloadKind == "" {
		dst.WorkloadKind = src.WorkloadKind
	}
	if len(dst.Labels) == 0 {
		dst.Labels = src.Labels
	}
	if len(dst.NamespaceLabels) == 0 {
		dst.NamespaceLabels = src.NamespaceLabels
	}
	dst.Names = mergeNames(dst.Names, src.Names)
}

// mergeNames returns the sorted union, without modifying its arguments.
func mergeNames(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	out := append(slices.Clone(a), b...)
	slices.Sort(out)
	return slices.Compact(out)
}

// mergeWorkloads adds the workloads of another recording. A CronJob ran if
// it did in any of them.
func mergeWorkloads(a, b []Workload) []Workload {
	out := slices.Clone(a)
	index := make(map[string]int, len(out))
	for i, w := range out {
		index[w.Kind+"/"+w.Key()] = i
	}
	for _, w := range b {
		if i, ok := index[w.Kind+"/"+w.Key()]; ok {
			out[i].Ran = out[i].Ran || w.Ran
			continue
		}
		index[w.Kind+"/"+w.Key()] = len(out)
		out = append(out, w)
	}
	return out
}

// Len is the number of distinct aggregated flows.
func (a *Aggregator) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.flows)
}

// Flows returns the aggregated flows in a stable order.
func (a *Aggregator) Flows() []Flow {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Flow, 0, len(a.flows))
	for _, f := range a.flows {
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Src.Key() != b.Src.Key() {
			return a.Src.Key() < b.Src.Key()
		}
		if a.Dst.Key() != b.Dst.Key() {
			return a.Dst.Key() < b.Dst.Key()
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Protocol < b.Protocol
	})
	return out
}

// Recording wraps the aggregated flows in the file format.
func (a *Aggregator) Recording(cluster string, start, end time.Time) *Recording {
	return &Recording{
		Version: SchemaVersion,
		Cluster: cluster,
		Start:   start.UTC(),
		End:     end.UTC(),
		Flows:   a.Flows(),
	}
}

// LoadAll reads one or more recordings and merges them into one, so
// recordings taken at different times (a busy hour, a nightly batch window)
// can be combined.
func LoadAll(paths ...string) (*Recording, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("no recording given")
	}
	if len(paths) == 1 {
		return Load(paths[0])
	}
	agg := NewAggregator()
	merged := &Recording{Version: SchemaVersion}
	for i, p := range paths {
		r, err := Load(p)
		if err != nil {
			return nil, err
		}
		for _, f := range r.Flows {
			agg.Add(f)
		}
		merged.Workloads = mergeWorkloads(merged.Workloads, r.Workloads)
		if i == 0 {
			merged.Cluster, merged.Source = r.Cluster, r.Source
		} else {
			if merged.Cluster != r.Cluster {
				merged.Cluster = ""
			}
			if merged.Source != r.Source {
				merged.Source = ""
			}
		}
		if merged.Start.IsZero() || (!r.Start.IsZero() && r.Start.Before(merged.Start)) {
			merged.Start = r.Start
		}
		if r.End.After(merged.End) {
			merged.End = r.End
		}
	}
	merged.Flows = agg.Flows()
	return merged, nil
}
