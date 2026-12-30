package coverage

import (
	"strings"
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
)

func TestAnalyze(t *testing.T) {
	pod := func(ns, name string) flow.Endpoint {
		return flow.Endpoint{Kind: flow.KindPod, Namespace: ns, Workload: name}
	}
	flows := []flow.Flow{
		{Src: pod("shop", "web"), Dst: pod("shop", "api"), Port: 80, Protocol: "TCP", Count: 500},
		{Src: pod("shop", "api"), Dst: pod("shop", "db"), Port: 5432, Protocol: "TCP", Count: 1},
		{Src: pod("shop", "web"), Dst: pod("shop", "db"), Port: 1, Protocol: "TCP"}, // count unknown
		{Src: pod("sys", "a"), Dst: pod("sys", "b"), Port: 1, Protocol: "TCP", Count: 1},
	}
	workloads := []flow.Workload{
		{Namespace: "shop", Name: "web", Kind: "Deployment"},
		{Namespace: "shop", Name: "idle", Kind: "Deployment"},
		{Namespace: "shop", Name: "weekly", Kind: "CronJob", Schedule: "0 3 * * 0"},
		{Namespace: "shop", Name: "quiet", Kind: "CronJob", Schedule: "* * * * *", Ran: true},
		{Namespace: "sys", Name: "idle", Kind: "Deployment"},
	}
	r := Analyze(flows, workloads, func(ns string) bool { return ns == "shop" })
	if len(r.MissedCronJobs) != 1 || r.MissedCronJobs[0].Name != "weekly" {
		t.Errorf("missed = %v", r.MissedCronJobs)
	}
	if len(r.Silent) != 2 || r.Silent[0].Name != "idle" || r.Silent[1].Name != "quiet" {
		t.Errorf("silent = %v", r.Silent)
	}
	if len(r.Rare) != 1 || r.Rare[0].Dst.Workload != "db" {
		t.Errorf("rare = %v", r.Rare)
	}
	if w := r.Warnings(); len(w) != 3 || !strings.Contains(w[0], "shop/weekly (0 3 * * 0)") {
		t.Errorf("warnings = %q", w)
	}
}
