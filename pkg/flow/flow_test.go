package flow

import (
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestLoadAllMerges(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	a := Endpoint{Kind: KindPod, Namespace: "ns", Workload: "a"}
	b := Endpoint{Kind: KindPod, Namespace: "ns", Workload: "b"}
	r1 := &Recording{Cluster: "c", Source: "hubble", Start: t0, End: t0.Add(time.Hour),
		Flows: []Flow{{Src: a, Dst: b, Port: 80, Protocol: "TCP", Count: 2}}}
	r2 := &Recording{Cluster: "c", Source: "hubble", Start: t0.Add(2 * time.Hour), End: t0.Add(3 * time.Hour),
		Flows: []Flow{{Src: a, Dst: b, Port: 80, Protocol: "TCP", Count: 3}, {Src: b, Dst: a, Port: 9090, Protocol: "TCP", Count: 1}}}
	p1, p2 := filepath.Join(dir, "1.json"), filepath.Join(dir, "2.json")
	if err := Save(p1, r1); err != nil {
		t.Fatal(err)
	}
	if err := Save(p2, r2); err != nil {
		t.Fatal(err)
	}
	m, err := LoadAll(p1, p2)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Flows) != 2 || m.Flows[0].Count != 5 {
		t.Fatalf("bad merge: %+v", m.Flows)
	}
	if m.Source != "hubble" || m.Cluster != "c" || !m.Start.Equal(t0) || !m.End.Equal(t0.Add(3*time.Hour)) {
		t.Fatalf("bad merged metadata: %+v", m)
	}
}

func TestLoadRejectsUnknownVersion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.json")
	if err := Save(p, &Recording{Version: "v9"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("expected version error")
	}
}

func TestLoadAllMergesNamesAndWorkloads(t *testing.T) {
	dir := t.TempDir()
	save := func(file, name string, ran bool) string {
		p := filepath.Join(dir, file)
		err := Save(p, &Recording{
			Flows: []Flow{{
				Src: Endpoint{Kind: KindPod, Namespace: "shop", Workload: "pay"},
				Dst: Endpoint{Kind: KindExternal, IP: "203.0.113.10", Names: []string{name}}, Port: 443, Protocol: "TCP",
			}},
			Workloads: []Workload{{Namespace: "shop", Name: "weekly", Kind: "CronJob", Ran: ran}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	r, err := LoadAll(save("a.json", "b.example.com", true), save("b.json", "a.example.com", false))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Flows) != 1 || !slices.Equal(r.Flows[0].Dst.Names, []string{"a.example.com", "b.example.com"}) {
		t.Errorf("flows = %+v", r.Flows)
	}
	if len(r.Workloads) != 1 || !r.Workloads[0].Ran {
		t.Errorf("workloads = %+v, want weekly to have run", r.Workloads)
	}
}
