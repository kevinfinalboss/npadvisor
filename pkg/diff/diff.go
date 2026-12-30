// Package diff compares the policies in place with the traffic actually
// observed: what they would break, what they leave open, which rules are
// never used and which are much wider than the traffic they carry.
package diff

import (
	"fmt"
	"sort"
	"strings"

	"github.com/kevinfinalboss/npadvisor/pkg/coverage"
	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/generate"
	"github.com/kevinfinalboss/npadvisor/pkg/policy"
	"github.com/kevinfinalboss/npadvisor/pkg/simulate"
)

// Severity ranks findings.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
)

func (s Severity) String() string {
	return [...]string{"info", "low", "medium", "high"}[s]
}

// MarshalText makes severities readable in JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// ParseSeverity parses "info", "low", "medium" or "high".
func ParseSeverity(v string) (Severity, error) {
	for s := Info; s <= High; s++ {
		if s.String() == strings.ToLower(v) {
			return s, nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (info, low, medium, high)", v)
}

// Kind classifies findings.
type Kind string

const (
	BlockedTraffic      Kind = "blocked-traffic"
	UnprotectedWorkload Kind = "unprotected-workload"
	BroadRule           Kind = "broad-rule"
	UnusedRule          Kind = "unused-rule"
	EmptyRule           Kind = "empty-rule"
	MissedCronJob       Kind = "missed-cronjob"
	SilentWorkload      Kind = "silent-workload"
	RareTraffic         Kind = "rare-traffic"
)

// Finding is one thing worth looking at.
type Finding struct {
	Severity Severity `json:"severity"`
	Kind     Kind     `json:"kind"`
	// Subject is the workload or "policy (direction rule N)" concerned.
	Subject string `json:"subject"`
	Message string `json:"message"`
	// Detail lists supporting facts (observed peers, blocking policies...).
	Detail []string `json:"detail,omitempty"`
}

// Options tune the analysis.
type Options struct {
	Simulate simulate.Options
	// Namespaces limits the unprotected-workload check. Empty means every
	// namespace except ExcludeNamespaces.
	Namespaces        []string
	ExcludeNamespaces []string
	// Workloads is the recording's inventory, to point out what the traffic
	// doesn't cover. Optional.
	Workloads []flow.Workload
}

// DefaultOptions mirror generate's defaults for system namespaces.
func DefaultOptions() Options {
	return Options{ExcludeNamespaces: generate.DefaultOptions().ExcludeNamespaces}
}

// Report is the result of a diff.
type Report struct {
	Findings []Finding `json:"findings"`
	// Fixes are additive policies that allow the blocked traffic. Each only
	// declares the direction it fixes, so it never isolates anything new.
	Fixes *policy.Set `json:"-"`
	// BlockedAfterFixes is how many observed flows the current policies plus
	// the fixes still block (should be 0; non-zero means a deny rule).
	BlockedAfterFixes int              `json:"blockedAfterFixes"`
	Simulation        *simulate.Report `json:"-"`
	Warnings          []string         `json:"warnings,omitempty"`
}

// Count returns the number of findings at or above a severity.
func (r *Report) Count(min Severity) int {
	n := 0
	for _, f := range r.Findings {
		if f.Severity >= min {
			n++
		}
	}
	return n
}

// Run compares policies with flows.
func Run(flows []flow.Flow, set *policy.Set, opts Options) (*Report, error) {
	sim, err := simulate.Run(flows, set, opts.Simulate)
	if err != nil {
		return nil, err
	}
	rep := &Report{Simulation: sim, Warnings: sim.Warnings}

	// 1. Observed traffic the policies would block.
	var blockedIn, blockedOut []flow.Flow
	for _, r := range sim.Results {
		if !r.Blocked() {
			continue
		}
		side := "ingress of " + r.Flow.Dst.String()
		if r.Verdict == simulate.BlockedByEgress {
			side = "egress of " + r.Flow.Src.String()
		}
		detail := []string{"by " + strings.Join(r.Isolating, ", ")}
		switch {
		case r.Tier == policy.TierAdmin:
			detail = append(detail, "a namespaced policy can't override the Admin tier: change that policy")
		case r.Tier == policy.TierBaseline:
			detail = append(detail, "a NetworkPolicy for the workload would take precedence, but it also isolates it: see `npadvisor generate`")
		case r.Verdict == simulate.BlockedByEgress:
			blockedOut = append(blockedOut, r.Flow)
		default:
			blockedIn = append(blockedIn, r.Flow)
		}
		rep.Findings = append(rep.Findings, Finding{
			Severity: High,
			Kind:     BlockedTraffic,
			Subject:  r.Flow.String(),
			Message:  "observed traffic would be blocked at the " + side,
			Detail:   detail,
		})
	}

	// 2. Workloads left open in a direction.
	include := namespaceFilter(opts)
	for _, w := range sim.Workloads {
		ns, _, _ := strings.Cut(w.Workload, "/")
		if !include(ns) {
			continue
		}
		var open []string
		if !w.Ingress {
			open = append(open, "ingress")
		}
		if !w.Egress {
			open = append(open, "egress")
		}
		if len(open) == 0 {
			continue
		}
		sev := Low
		if !w.Ingress {
			sev = Medium // anything in the cluster can reach it
		}
		rep.Findings = append(rep.Findings, Finding{
			Severity: sev,
			Kind:     UnprotectedWorkload,
			Subject:  w.Workload,
			Message:  "no policy isolates its " + strings.Join(open, " or "),
			Detail:   []string{"run `npadvisor generate -n " + ns + "` for least-privilege policies"},
		})
	}

	// 3. Rules wider than the traffic they carry, and rules never used.
	for _, u := range sim.Rules {
		subject := fmt.Sprintf("%s (%s rule %d)", u.Policy, u.Direction, u.Index+1)
		switch {
		case u.Empty:
			rep.Findings = append(rep.Findings, Finding{
				Severity: Medium,
				Kind:     EmptyRule,
				Subject:  subject,
				Message:  fmt.Sprintf("`%s: [{}]` allows nothing in Cilium: it only switches the endpoint to default deny for %s", u.Direction, u.Direction),
				Detail: []string{
					"in a Kubernetes NetworkPolicy `[{}]` means the opposite (allow everything); if that was the intent use toEntities/fromEntities: [all]",
					"if default deny was the intent, this is fine",
				},
			})
		case u.Hits == 0 && u.Unobservable:
			// Node-originated traffic is never recorded; nothing to conclude.
		case u.Hits == 0:
			rep.Findings = append(rep.Findings, Finding{
				Severity: Low,
				Kind:     UnusedRule,
				Subject:  subject,
				Message:  "no observed traffic used this rule: " + u.Summary,
				Detail:   []string{"remove it if the recording covers all usage (cron jobs, failover, batch windows)"},
			})
		case len(u.Broad) > 0:
			detail := []string{"rule: " + u.Summary, "observed: " + summarizeMatched(u.Matched, 6)}
			rep.Findings = append(rep.Findings, Finding{
				Severity: Medium,
				Kind:     BroadRule,
				Subject:  subject,
				Message:  fmt.Sprintf("allows %s; observed traffic used it for %s", strings.Join(u.Broad, ", "), plural(len(u.Matched), "peer/port combination")),
				Detail:   detail,
			})
		}
	}

	// 4. What the recording doesn't cover.
	cov := coverage.Analyze(flows, opts.Workloads, include)
	for _, w := range cov.MissedCronJobs {
		rep.Findings = append(rep.Findings, Finding{
			Severity: Low,
			Kind:     MissedCronJob,
			Subject:  w.Key(),
			Message:  "didn't run during the recording (" + w.Schedule + "): whether the policies allow its traffic is unknown",
			Detail:   []string{"record while it runs and add that recording with another -f"},
		})
	}
	for _, w := range cov.Silent {
		rep.Findings = append(rep.Findings, Finding{
			Severity: Info,
			Kind:     SilentWorkload,
			Subject:  w.Key(),
			Message:  "the " + w.Kind + " had no traffic during the recording: whether the policies suit it is unknown",
		})
	}
	for _, f := range cov.Rare {
		rep.Findings = append(rep.Findings, Finding{
			Severity: Info,
			Kind:     RareTraffic,
			Subject:  f.String(),
			Message:  "seen only " + plural(int(f.Count), "time") + " during the recording",
		})
	}

	// 5. Fixes for the blocked traffic, verified by simulation.
	rep.Fixes = &policy.Set{}
	for dir, fl := range map[string][]flow.Flow{"ingress": blockedIn, "egress": blockedOut} {
		if len(fl) == 0 {
			continue
		}
		g := generate.DefaultOptions()
		g.DefaultDeny = false
		g.ExcludeNamespaces = nil
		g.Direction = dir
		g.NameSuffix = "-fix"
		g.Cilium = opts.Simulate.Cilium
		res, err := generate.Generate(fl, g)
		if err != nil {
			return nil, err
		}
		rep.Fixes.Add(res.Policies)
		rep.Warnings = append(rep.Warnings, res.Warnings...)
	}
	sortFixes(rep.Fixes)
	if rep.Fixes.Len() > 0 {
		combined := &policy.Set{}
		combined.Add(set)
		combined.Add(rep.Fixes)
		after, err := simulate.Run(flows, combined, opts.Simulate)
		if err != nil {
			return nil, err
		}
		rep.BlockedAfterFixes = after.Blocked
	}

	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Subject < b.Subject
	})
	return rep, nil
}

func namespaceFilter(opts Options) func(string) bool {
	wanted := map[string]bool{}
	for _, ns := range opts.Namespaces {
		wanted[ns] = true
	}
	excluded := map[string]bool{}
	for _, ns := range opts.ExcludeNamespaces {
		excluded[ns] = true
	}
	return func(ns string) bool {
		if len(wanted) > 0 {
			return wanted[ns]
		}
		return !excluded[ns]
	}
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func summarizeMatched(m []string, max int) string {
	if len(m) <= max {
		return strings.Join(m, "; ")
	}
	return strings.Join(m[:max], "; ") + fmt.Sprintf("; … and %d more", len(m)-max)
}

func sortFixes(s *policy.Set) {
	sort.Slice(s.Kubernetes, func(i, j int) bool {
		a, b := s.Kubernetes[i], s.Kubernetes[j]
		return a.Namespace+"/"+a.Name < b.Namespace+"/"+b.Name
	})
	sort.Slice(s.Cilium, func(i, j int) bool { return s.Cilium[i].Name() < s.Cilium[j].Name() })
}
