package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/kube"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	boutiqueFlows    = "../../examples/boutique/flows.json"
	boutiqueExisting = "../../examples/boutique/existing-policy.yaml"
	ciliumFlows      = "../../examples/cilium/flows.json"
	ciliumExisting   = "../../examples/cilium/existing-policies.yaml"
)

// run executes the CLI in-process and returns stdout, stderr and the error.
func run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	root := newRoot()
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errOut.String(), err
}

func exitCode(err error) int {
	var ee *exitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.code
	default:
		return 1
	}
}

func TestGenerateThenSimulateAllowsEverything(t *testing.T) {
	dir := t.TempDir()
	if _, stderr, err := run(t, "generate", "-f", boutiqueFlows, "-o", dir); err != nil {
		t.Fatalf("generate: %v\n%s", err, stderr)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if len(files) == 0 {
		t.Fatal("generate wrote no files")
	}
	out, stderr, err := run(t, "simulate", "-f", boutiqueFlows, "-p", dir, "--fail-on-block")
	if err != nil {
		t.Fatalf("generated policies block observed traffic: %v\n%s%s", err, out, stderr)
	}
}

func TestSimulateFailOnBlockExitsTwo(t *testing.T) {
	out, _, err := run(t, "simulate", "-f", boutiqueFlows, "-p", boutiqueExisting, "--fail-on-block")
	if code := exitCode(err); code != 2 {
		t.Fatalf("exit code %d (%v), want 2 for blocked flows", code, err)
	}
	if !strings.Contains(out, "BLOCKED") {
		t.Errorf("output doesn't list the blocked flow:\n%s", out)
	}
}

func TestDiffFailOnHighExitsTwoAndWritesFixes(t *testing.T) {
	fixes := filepath.Join(t.TempDir(), "fixes.yaml")
	out, _, err := run(t, "diff", "-f", ciliumFlows, "-p", ciliumExisting, "--fail-on", "high", "--fix-output", fixes)
	if code := exitCode(err); code != 2 {
		t.Fatalf("exit code %d (%v), want 2 for high findings", code, err)
	}
	if !strings.Contains(out, "blocked-traffic") {
		t.Errorf("no blocked-traffic finding:\n%s", out)
	}
	// The fixes must actually unblock the traffic.
	if _, stderr, err := run(t, "simulate", "-f", ciliumFlows, "-p", ciliumExisting, "-p", fixes, "--fail-on-block"); err != nil {
		t.Fatalf("existing policies + fixes still block traffic: %v\n%s", err, stderr)
	}
}

func TestFlowsFlagIsRequired(t *testing.T) {
	for _, cmd := range []string{"generate", "simulate", "diff"} {
		if _, _, err := run(t, cmd); err == nil {
			t.Errorf("%s without -f should fail", cmd)
		}
	}
}

func TestResolveCNI(t *testing.T) {
	hubble := &flow.Recording{Source: "hubble"}
	conntrack := &flow.Recording{Source: "conntrack"}
	for _, c := range []struct {
		flag string
		rec  *flow.Recording
		want bool
	}{
		{"auto", hubble, true},
		{"", hubble, true},
		{"auto", conntrack, false},
		{"generic", hubble, false},
		{"cilium", conntrack, true},
	} {
		got, err := resolveCNI(c.flag, c.rec, &bytes.Buffer{})
		if err != nil || got != c.want {
			t.Errorf("--cni %q on %s recording: cilium=%v err=%v, want %v", c.flag, c.rec.Source, got, err, c.want)
		}
	}
	if _, err := resolveCNI("calico", conntrack, &bytes.Buffer{}); err == nil {
		t.Error("unknown --cni should fail")
	}
}

func TestDetectSource(t *testing.T) {
	ctx := context.Background()
	empty := &kube.Client{Clientset: fake.NewClientset()}
	withRelay := &kube.Client{Clientset: fake.NewClientset(&corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "hubble-relay"},
	})}
	if got := detectSource(ctx, empty, "kube-system", "hubble-relay", ""); got != "conntrack" {
		t.Errorf("no relay: %s, want conntrack", got)
	}
	if got := detectSource(ctx, withRelay, "kube-system", "hubble-relay", ""); got != "hubble" {
		t.Errorf("relay present: %s, want hubble", got)
	}
	if got := detectSource(ctx, empty, "kube-system", "hubble-relay", "localhost:4245"); got != "hubble" {
		t.Errorf("--hubble-addr given: %s, want hubble", got)
	}
}

func TestDefaultAgentImage(t *testing.T) {
	defer func(v string) { version = v }(version)
	for v, want := range map[string]string{
		"v0.1.1":                  "ghcr.io/kevinfinalboss/npadvisor:0.1.1",
		"0.2.0":                   "ghcr.io/kevinfinalboss/npadvisor:0.2.0",
		"dev":                     "ghcr.io/kevinfinalboss/npadvisor:latest",
		"":                        "ghcr.io/kevinfinalboss/npadvisor:latest",
		"v0.1.0-4-gaba1065":       "ghcr.io/kevinfinalboss/npadvisor:latest",
		"v0.1.0-4-gaba1065-dirty": "ghcr.io/kevinfinalboss/npadvisor:latest",
	} {
		version = v
		if got := defaultAgentImage(); got != want {
			t.Errorf("version %q: %s, want %s", v, got, want)
		}
	}
}

func TestPluginModeUsage(t *testing.T) {
	defer func(a []string) { os.Args = a }(os.Args)

	os.Args = []string{"/usr/local/bin/npadvisor"}
	if got := newRoot().UseLine(); !strings.HasPrefix(got, "npadvisor") {
		t.Errorf("standalone usage %q", got)
	}

	os.Args = []string{"/home/u/.krew/bin/kubectl-npadvisor"}
	root := newRoot()
	if got := root.UseLine(); !strings.HasPrefix(got, "kubectl npadvisor") {
		t.Errorf("plugin usage %q, want it to start with \"kubectl npadvisor\"", got)
	}
	for _, c := range root.Commands() {
		for _, line := range strings.Split(c.Example, "\n") {
			if strings.HasPrefix(line, "  npadvisor ") {
				t.Errorf("%s example not rewritten for plugin mode: %q", c.Name(), line)
			}
		}
	}
}
