package record

import (
	"context"
	"fmt"

	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Enricher fills in what flow sources don't know from the Kubernetes API:
// the pod's full label set (Cilium identities drop some labels), the
// namespace labels, and the container named ports.
type Enricher struct {
	cs     kubernetes.Interface
	pods   map[string]*corev1.Pod // ns/name -> pod (nil if gone)
	nss    map[string]map[string]string
	owners map[string]*metav1.OwnerReference // ns/kind/name -> its controller (nil if none)
	// Warnings collects non-fatal lookup problems.
	Warnings []string
}

// NewEnricher returns an enricher backed by the clientset.
func NewEnricher(cs kubernetes.Interface) *Enricher {
	return &Enricher{
		cs:     cs,
		pods:   map[string]*corev1.Pod{},
		nss:    map[string]map[string]string{},
		owners: map[string]*metav1.OwnerReference{},
	}
}

// Enrich updates the endpoints of every flow and returns the flows
// re-aggregated, since resolving workloads can merge flows that the source
// reported under different names (e.g. a pod name and its Deployment).
func (e *Enricher) Enrich(ctx context.Context, flows []flow.Flow) []flow.Flow {
	agg := flow.NewAggregator()
	for i := range flows {
		e.endpoint(ctx, &flows[i].Src)
		e.endpoint(ctx, &flows[i].Dst)
		agg.Add(flows[i])
	}
	return agg.Flows()
}

func (e *Enricher) endpoint(ctx context.Context, ep *flow.Endpoint) {
	if !ep.IsPod() {
		return
	}
	if labels, ok := e.namespace(ctx, ep.Namespace); ok {
		ep.NamespaceLabels = withoutName(labels)
	}
	if ep.PodName == "" {
		return
	}
	pod := e.pod(ctx, ep.Namespace, ep.PodName)
	if pod == nil {
		return
	}
	if len(pod.Labels) > 0 {
		ep.Labels = copyMap(pod.Labels)
	}
	if kind, name := e.workload(ctx, pod); name != "" {
		ep.WorkloadKind, ep.Workload = kind, name
	}
	named := map[string]int32{}
	for _, c := range pod.Spec.Containers {
		for _, p := range c.Ports {
			if p.Name != "" {
				named[p.Name] = p.ContainerPort
			}
		}
	}
	if len(named) > 0 {
		ep.NamedPorts = named
	}
}

func (e *Enricher) pod(ctx context.Context, ns, name string) *corev1.Pod {
	k := ns + "/" + name
	if p, ok := e.pods[k]; ok {
		return p
	}
	p, err := e.cs.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			e.Warnings = append(e.Warnings, fmt.Sprintf("get pod %s: %v", k, err))
		}
		p = nil // pod is gone; keep the labels the flow source gave us
	}
	e.pods[k] = p
	return p
}

// workload follows controller owner references up to the top-level object:
// Pod -> ReplicaSet -> Deployment, Pod -> Job -> CronJob, Pod -> StatefulSet...
func (e *Enricher) workload(ctx context.Context, pod *corev1.Pod) (kind, name string) {
	ref := metav1.GetControllerOf(pod)
	if ref == nil {
		return "Pod", pod.Name
	}
	kind, name = ref.Kind, ref.Name
	for depth := 0; depth < 3; depth++ {
		parent := e.owner(ctx, pod.Namespace, kind, name)
		if parent == nil {
			break
		}
		kind, name = parent.Kind, parent.Name
	}
	return kind, name
}

func (e *Enricher) owner(ctx context.Context, ns, kind, name string) *metav1.OwnerReference {
	k := ns + "/" + kind + "/" + name
	if ref, ok := e.owners[k]; ok {
		return ref
	}
	var (
		obj metav1.Object
		err error
	)
	switch kind {
	case "ReplicaSet":
		obj, err = e.cs.AppsV1().ReplicaSets(ns).Get(ctx, name, metav1.GetOptions{})
	case "Job":
		obj, err = e.cs.BatchV1().Jobs(ns).Get(ctx, name, metav1.GetOptions{})
	default:
		// StatefulSet, DaemonSet, Deployment...: already top-level for us.
		e.owners[k] = nil
		return nil
	}
	var ref *metav1.OwnerReference
	if err == nil {
		ref = metav1.GetControllerOfNoCopy(obj)
	} else if !apierrors.IsNotFound(err) {
		e.Warnings = append(e.Warnings, fmt.Sprintf("get %s %s/%s: %v", kind, ns, name, err))
	}
	e.owners[k] = ref
	return ref
}

func (e *Enricher) namespace(ctx context.Context, name string) (map[string]string, bool) {
	if l, ok := e.nss[name]; ok {
		return l, l != nil
	}
	ns, err := e.cs.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		e.Warnings = append(e.Warnings, fmt.Sprintf("get namespace %s: %v", name, err))
		e.nss[name] = nil
		return nil, false
	}
	e.nss[name] = ns.Labels
	return ns.Labels, true
}

// The name label is implied (see flow.Endpoint.NamespaceLabelsWithName).
func withoutName(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if k != "kubernetes.io/metadata.name" {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func copyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
