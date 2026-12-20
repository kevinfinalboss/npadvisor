package record

import (
	"testing"
	"time"

	"github.com/kevinfinalboss/npadvisor/internal/agent"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func testPod(ns, name, node, ip string, labels map[string]string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(ns + "/" + name), Labels: labels},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIPs: []corev1.PodIP{{IP: ip}}},
	}
}

func testResolver() *resolver {
	r := newResolver()
	r.setPod(testPod("demo", "web-1", "node-a", "10.244.1.3", map[string]string{"app": "web"}), false)
	r.setPod(testPod("demo", "api-1", "node-b", "10.244.2.3", map[string]string{"app": "api"}), false)
	r.setNode(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
		Spec:       corev1.NodeSpec{PodCIDRs: []string{"10.244.1.0/24"}},
		Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "172.18.0.2"}}},
	})
	r.setNode(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-b"},
		Spec:       corev1.NodeSpec{PodCIDRs: []string{"10.244.2.0/24"}},
		Status:     corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "172.18.0.3"}}},
	})
	r.setService(&corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"},
		Spec:       corev1.ServiceSpec{ClusterIPs: []string{"10.96.0.1"}},
	})
	return r
}

func ev(src string, sport uint16, dst string, dport uint16, rsrc string, rsport uint16) agent.Event {
	return agent.Event{Time: time.Unix(0, 0), Proto: "TCP", Src: src, SrcPort: sport, Dst: dst, DstPort: dport, ReplySrc: rsrc, ReplySrcPort: rsport}
}

func TestConntrackServiceIsResolvedToBackend(t *testing.T) {
	r := testResolver()
	// web -> Service 10.96.10.10:9000, DNATed to api pod :9000.
	f, reason := r.convert("node-a", ev("10.244.1.3", 40000, "10.96.10.10", 9000, "10.244.2.3", 9000))
	if reason != SkipNone {
		t.Fatalf("skipped: %s", reason)
	}
	if f.Src.Namespace != "demo" || f.Src.PodName != "web-1" || f.Dst.PodName != "api-1" || f.Port != 9000 {
		t.Fatalf("unexpected flow %+v", f)
	}
}

func TestConntrackServicePortIsTranslated(t *testing.T) {
	r := testResolver()
	// Service port 80 -> targetPort 8080: policies need the pod port.
	f, reason := r.convert("node-b", ev("10.244.2.3", 40000, "10.96.20.20", 80, "10.244.1.3", 8080))
	if reason != SkipNone || f.Port != 8080 {
		t.Fatalf("want port 8080, got %d (%s)", f.Port, reason)
	}
}

func TestConntrackDeduplicatesAcrossNodes(t *testing.T) {
	r := testResolver()
	e := ev("10.244.1.3", 40000, "10.244.2.3", 9000, "10.244.2.3", 9000)
	if _, reason := r.convert("node-a", e); reason != SkipNone {
		t.Fatalf("source node should keep the flow, got %s", reason)
	}
	if _, reason := r.convert("node-b", e); reason != SkipOtherNode {
		t.Fatalf("destination node should drop the duplicate, got %s", reason)
	}
}

func TestConntrackHostAndApiserver(t *testing.T) {
	r := testResolver()
	// kubelet probe: node-a's bridge address -> local pod.
	if _, reason := r.convert("node-a", ev("10.244.1.1", 50000, "10.244.1.3", 8080, "10.244.1.3", 8080)); reason != SkipHostIngress {
		t.Fatalf("bridge address should be host ingress, got %s", reason)
	}
	// node IP -> local pod.
	if _, reason := r.convert("node-a", ev("172.18.0.2", 50000, "10.244.1.3", 8080, "10.244.1.3", 8080)); reason != SkipHostIngress {
		t.Fatalf("node IP should be host ingress, got %s", reason)
	}
	// pod -> kubernetes Service -> apiserver on node-b.
	f, reason := r.convert("node-a", ev("10.244.1.3", 40000, "10.96.0.1", 443, "172.18.0.3", 6443))
	if reason != SkipNone || !f.Dst.HasEntity("kube-apiserver") || f.Dst.IP != "172.18.0.3" || f.Port != 6443 {
		t.Fatalf("apiserver flow: %+v (%s)", f, reason)
	}
	// node <-> internet is not pod traffic.
	if _, reason := r.convert("node-a", ev("172.18.0.2", 50000, "1.1.1.1", 443, "1.1.1.1", 443)); reason != SkipNodeToNode {
		t.Fatalf("node to internet: got %s", reason)
	}
	// gone pod in a pod range.
	if _, reason := r.convert("node-a", ev("10.244.1.3", 40000, "10.244.2.99", 80, "10.244.2.99", 80)); reason != SkipUnknownIP {
		t.Fatalf("unknown pod IP: got %s", reason)
	}
}

func TestConntrackExternalClient(t *testing.T) {
	r := testResolver()
	f, reason := r.convert("node-a", ev("192.168.1.50", 50000, "172.18.0.2", 30080, "10.244.1.3", 8080))
	if reason != SkipNone || !f.Src.IsWorld() || f.Src.IP != "192.168.1.50" || f.Port != 8080 {
		t.Fatalf("external client via NodePort: %+v (%s)", f, reason)
	}
}

func TestResolverKeepsFinishedPodUntilIPReused(t *testing.T) {
	r := testResolver()
	done := testPod("demo", "job-1", "node-a", "10.244.1.9", map[string]string{"app": "job"})
	r.setPod(done, false)
	done.Status.Phase = corev1.PodSucceeded
	r.setPod(done, false)
	if got, ok := r.resolve("10.244.1.9"); !ok || got.pod == nil || got.pod.Name != "job-1" {
		t.Fatal("finished pod should still resolve")
	}
	r.setPod(testPod("demo", "new-1", "node-a", "10.244.1.9", nil), false)
	if got, _ := r.resolve("10.244.1.9"); got.pod.Name != "new-1" {
		t.Fatal("a new pod should take over the IP")
	}
}
