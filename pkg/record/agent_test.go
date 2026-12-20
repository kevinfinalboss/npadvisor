package record

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/kevinfinalboss/npadvisor/pkg/kube"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// The agent's footprint is documented in the README and the krew caveats;
// these tests keep it from growing silently.
func TestAgentDaemonSetSecurity(t *testing.T) {
	ds := agentDaemonSet("npadvisor-abc123", ConntrackOptions{Image: "ghcr.io/x/npadvisor:1.2.3", IncludeExisting: true})
	pod := ds.Spec.Template.Spec
	if !pod.HostNetwork {
		t.Error("agent must use hostNetwork to see the node's conntrack table")
	}
	if pod.AutomountServiceAccountToken == nil || *pod.AutomountServiceAccountToken {
		t.Error("agent must not mount a service account token: it never talks to the API")
	}
	if len(pod.Tolerations) != 1 || pod.Tolerations[0].Operator != corev1.TolerationOpExists {
		t.Error("agent must tolerate every taint so every node is recorded")
	}
	if len(pod.Containers) != 1 {
		t.Fatalf("want one container, got %d", len(pod.Containers))
	}
	c := pod.Containers[0]
	if c.Image != "ghcr.io/x/npadvisor:1.2.3" {
		t.Errorf("image = %q", c.Image)
	}
	sc := c.SecurityContext
	if sc == nil || sc.Capabilities == nil {
		t.Fatal("missing security context")
	}
	if !slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) ||
		!slices.Equal(sc.Capabilities.Add, []corev1.Capability{"NET_ADMIN"}) {
		t.Errorf("capabilities = drop %v add %v, want drop [ALL] add [NET_ADMIN]", sc.Capabilities.Drop, sc.Capabilities.Add)
	}
	if sc.Privileged != nil && *sc.Privileged {
		t.Error("agent must not be privileged")
	}
	if sc.AllowPrivilegeEscalation == nil || *sc.AllowPrivilegeEscalation {
		t.Error("privilege escalation must be off")
	}
	if sc.ReadOnlyRootFilesystem == nil || !*sc.ReadOnlyRootFilesystem {
		t.Error("root filesystem must be read-only")
	}
	if c.Resources.Limits.Cpu().IsZero() || c.Resources.Limits.Memory().IsZero() {
		t.Error("agent needs CPU and memory limits")
	}
	if !slices.Equal(c.Args, []string{"agent", "conntrack"}) {
		t.Errorf("args = %v", c.Args)
	}
}

func TestAgentDaemonSetNoExisting(t *testing.T) {
	ds := agentDaemonSet("ns", ConntrackOptions{Image: "img"})
	if args := ds.Spec.Template.Spec.Containers[0].Args; !slices.Contains(args, "--existing=false") {
		t.Errorf("args = %v, want --existing=false when IncludeExisting is off", args)
	}
}

func TestDeployCreatesLabeledNamespaceAndDaemonSet(t *testing.T) {
	cs := fake.NewClientset()
	var log bytes.Buffer
	s := NewConntrackSource(&kube.Client{Clientset: cs}, ConntrackOptions{Image: "img:1", Log: &log})
	ns, err := s.deploy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ns, "npadvisor-") || len(ns) != len("npadvisor-")+6 {
		t.Errorf("namespace %q, want npadvisor-xxxxxx", ns)
	}
	got, err := cs.CoreV1().Namespaces().Get(context.Background(), ns, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// e2e and cleanup find leftovers by this label.
	if got.Labels["app.kubernetes.io/managed-by"] != "npadvisor" {
		t.Errorf("namespace labels %v: missing managed-by=npadvisor", got.Labels)
	}
	if got.Labels["pod-security.kubernetes.io/enforce"] != "privileged" {
		t.Errorf("namespace labels %v: hostNetwork+NET_ADMIN needs the privileged PSA level", got.Labels)
	}
	if _, err := cs.AppsV1().DaemonSets(ns).Get(context.Background(), "npadvisor-agent", metav1.GetOptions{}); err != nil {
		t.Errorf("agent DaemonSet: %v", err)
	}
	if !strings.Contains(log.String(), ns) {
		t.Errorf("log %q doesn't name the namespace", log.String())
	}
}

func TestDeployTwiceUsesFreshNamespaces(t *testing.T) {
	cs := fake.NewClientset()
	s := NewConntrackSource(&kube.Client{Clientset: cs}, ConntrackOptions{Image: "img"})
	a, err := s.deploy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.deploy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatalf("two recordings shared namespace %s", a)
	}
}
