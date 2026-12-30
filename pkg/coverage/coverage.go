// Package coverage finds what a recording can't vouch for: scheduled jobs
// that didn't run, workloads that were silent, and traffic seen so rarely
// that similar connections were probably missed.
package coverage

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
)

// RareCount is the most connections a flow can have and still count as rare.
const RareCount = 2

// Report lists the blind spots of a recording.
type Report struct {
	// MissedCronJobs had no job running during the recording and no traffic.
	MissedCronJobs []flow.Workload
	// Silent are the other deployed workloads without any traffic.
	Silent []flow.Workload
	// Rare are the flows seen at most RareCount times.
	Rare []flow.Flow
}

// Analyze looks at the namespaces include accepts.
func Analyze(flows []flow.Flow, workloads []flow.Workload, include func(ns string) bool) Report {
	var r Report
	seen := map[string]bool{}
	for _, f := range flows {
		wanted := false
		for _, ep := range []flow.Endpoint{f.Src, f.Dst} {
			if ep.IsPod() {
				seen[ep.Key()] = true
				wanted = wanted || include(ep.Namespace)
			}
		}
		// Handwritten recordings may leave the count out (0): unknown.
		if wanted && f.Count > 0 && f.Count <= RareCount {
			r.Rare = append(r.Rare, f)
		}
	}
	for _, w := range workloads {
		switch {
		case !include(w.Namespace) || seen[w.Key()]:
		case w.Kind == "CronJob" && !w.Ran:
			r.MissedCronJobs = append(r.MissedCronJobs, w)
		default:
			r.Silent = append(r.Silent, w)
		}
	}
	for _, l := range [][]flow.Workload{r.MissedCronJobs, r.Silent} {
		sort.Slice(l, func(i, j int) bool { return l[i].Key() < l[j].Key() })
	}
	return r
}

// Warnings summarizes the report for someone about to enforce policies
// generated from the recording.
func (r Report) Warnings() []string {
	var out []string
	if n := len(r.MissedCronJobs); n > 0 {
		out = append(out, fmt.Sprintf("CronJobs that didn't run during the recording (%d), so the policies don't allow their traffic; record while they run and merge with another -f: %s",
			n, list(r.MissedCronJobs, func(w flow.Workload) string { return fmt.Sprintf("%s (%s)", w.Key(), w.Schedule) })))
	}
	if n := len(r.Silent); n > 0 {
		out = append(out, fmt.Sprintf("workloads without traffic during the recording (%d), which a namespace-wide default deny cuts off: %s",
			n, list(r.Silent, flow.Workload.Key)))
	}
	if n := len(r.Rare); n > 0 {
		out = append(out, fmt.Sprintf("flows seen only once or twice (%d), so other rare traffic was probably missed; a longer recording is safer: %s",
			n, list(r.Rare, flow.Flow.String)))
	}
	return out
}

func list[T any](items []T, name func(T) string) string {
	const max = 5
	var names []string
	for i, it := range items {
		if i == max {
			names = append(names, fmt.Sprintf("and %d more", len(items)-max))
			break
		}
		names = append(names, name(it))
	}
	return strings.Join(names, ", ")
}
