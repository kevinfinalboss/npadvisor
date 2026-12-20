package record

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/kevinfinalboss/npadvisor/internal/agent"
	"github.com/kevinfinalboss/npadvisor/pkg/flow"
	"github.com/kevinfinalboss/npadvisor/pkg/kube"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/tools/cache"
)

// More reasons specific to the conntrack source.
const (
	SkipOtherNode  SkipReason = "seen on a node that doesn't own it (deduplicated)"
	SkipUnknownIP  SkipReason = "address in a pod range but no pod has it (pod gone?)"
	SkipNodeToNode SkipReason = "between nodes or nodes and the outside, not pod traffic"
)

// ConntrackOptions configure the conntrack source.
type ConntrackOptions struct {
	// Image of the agent (the npadvisor image).
	Image string
	// Namespaces limits recording to flows with a pod in these namespaces.
	Namespaces []string
	// IncludeExisting also records connections already open when the agents
	// start (long-lived pools, streams), which produce no new events.
	IncludeExisting bool
	// KeepAgent leaves the agent namespace in place (debugging).
	KeepAgent bool
	// ReadyTimeout bounds how long to wait for the agents to start.
	ReadyTimeout time.Duration
	// Log receives progress messages.
	Log io.Writer
}

// ConntrackSource deploys a short-lived agent DaemonSet that reads each
// node's connection tracking table, and resolves addresses to workloads.
type ConntrackSource struct {
	kc   *kube.Client
	opts ConntrackOptions
}

// NewConntrackSource returns a conntrack source.
func NewConntrackSource(kc *kube.Client, opts ConntrackOptions) *ConntrackSource {
	if opts.ReadyTimeout == 0 {
		opts.ReadyTimeout = 2 * time.Minute
	}
	if opts.Log == nil {
		opts.Log = io.Discard
	}
	return &ConntrackSource{kc: kc, opts: opts}
}

const agentLabel = "app.kubernetes.io/name"

// Run deploys the agents, records until ctx is done and removes the agents.
func (s *ConntrackSource) Run(ctx context.Context, agg *flow.Aggregator, stats *Stats) (err error) {
	cs := s.kc.Clientset

	// Watch pods, services and nodes to resolve addresses as they come.
	res := newResolver()
	factory := informers.NewSharedInformerFactory(cs, 10*time.Minute)
	res.watch(factory)
	stopInformers := make(chan struct{})
	defer close(stopInformers)
	factory.Start(stopInformers)
	syncCtx, cancelSync := context.WithTimeout(ctx, time.Minute)
	defer cancelSync()
	for typ, ok := range factory.WaitForCacheSync(syncCtx.Done()) {
		if !ok {
			return fmt.Errorf("cache for %v did not sync", typ)
		}
	}

	ns, err := s.deploy(ctx)
	if err != nil {
		return err
	}
	if !s.opts.KeepAgent {
		defer func() {
			cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			bg := metav1.DeletePropagationBackground
			if derr := cs.CoreV1().Namespaces().Delete(cctx, ns, metav1.DeleteOptions{PropagationPolicy: &bg}); derr != nil {
				fmt.Fprintf(s.opts.Log, "warning: could not remove agent namespace %s: %v (kubectl delete ns %s)\n", ns, derr, ns)
			} else {
				fmt.Fprintf(s.opts.Log, "removed agent namespace %s\n", ns)
			}
		}()
	} else {
		defer fmt.Fprintf(s.opts.Log, "agents left running in namespace %s (--keep-agent)\n", ns)
	}

	pods, err := s.waitReady(ctx, ns)
	if err != nil {
		return err
	}
	fmt.Fprintf(s.opts.Log, "%d agents running in namespace %s\n", len(pods), ns)

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		firstEr error
	)
	handle := func(node string, ev agent.Event) {
		mu.Lock()
		defer mu.Unlock()
		stats.Seen++
		f, reason := res.convert(node, ev)
		if reason == SkipNone && !inNamespaces(f, s.opts.Namespaces) {
			reason = SkipNamespace
		}
		if reason != SkipNone {
			stats.skip(reason)
			return
		}
		stats.Recorded++
		agg.Add(f)
	}
	for _, p := range pods {
		wg.Add(1)
		go func(p corev1.Pod) {
			defer wg.Done()
			if err := s.follow(ctx, ns, p, handle); err != nil && ctx.Err() == nil {
				mu.Lock()
				if firstEr == nil {
					firstEr = fmt.Errorf("agent %s on %s: %w", p.Name, p.Spec.NodeName, err)
				}
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	return firstEr
}

func (s *ConntrackSource) deploy(ctx context.Context) (string, error) {
	suffix := make([]byte, 3)
	_, _ = rand.Read(suffix)
	ns := "npadvisor-" + hex.EncodeToString(suffix)
	labels := map[string]string{
		"app.kubernetes.io/managed-by": "npadvisor",
		// hostNetwork + NET_ADMIN is not allowed by the baseline profile.
		"pod-security.kubernetes.io/enforce": "privileged",
	}
	cs := s.kc.Clientset
	if _, err := cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: ns, Labels: labels},
	}, metav1.CreateOptions{}); err != nil {
		return "", fmt.Errorf("create agent namespace: %w", err)
	}
	if _, err := cs.AppsV1().DaemonSets(ns).Create(ctx, agentDaemonSet(ns, s.opts), metav1.CreateOptions{}); err != nil {
		return ns, fmt.Errorf("create agent daemonset: %w", err)
	}
	fmt.Fprintf(s.opts.Log, "deployed agent DaemonSet in namespace %s (image %s)\n", ns, s.opts.Image)
	return ns, nil
}

func agentDaemonSet(ns string, opts ConntrackOptions) *appsv1.DaemonSet {
	sel := map[string]string{agentLabel: "npadvisor-agent"}
	no, yes, root := false, true, int64(0)
	grace := int64(1)
	args := []string{"agent", "conntrack"}
	if !opts.IncludeExisting {
		args = append(args, "--existing=false")
	}
	return &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: "npadvisor-agent", Namespace: ns, Labels: sel},
		Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: sel},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: sel},
				Spec: corev1.PodSpec{
					HostNetwork:                   true,
					DNSPolicy:                     corev1.DNSClusterFirstWithHostNet,
					AutomountServiceAccountToken:  &no,
					TerminationGracePeriodSeconds: &grace,
					Tolerations:                   []corev1.Toleration{{Operator: corev1.TolerationOpExists}},
					Containers: []corev1.Container{{
						Name:            "agent",
						Image:           opts.Image,
						ImagePullPolicy: corev1.PullIfNotPresent,
						Args:            args,
						Env: []corev1.EnvVar{{
							Name:      "NODE_NAME",
							ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "spec.nodeName"}},
						}},
						SecurityContext: &corev1.SecurityContext{
							RunAsUser:                &root,
							AllowPrivilegeEscalation: &no,
							ReadOnlyRootFilesystem:   &yes,
							Capabilities: &corev1.Capabilities{
								Drop: []corev1.Capability{"ALL"},
								Add:  []corev1.Capability{"NET_ADMIN"},
							},
						},
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceCPU:    resource.MustParse("10m"),
								corev1.ResourceMemory: resource.MustParse("32Mi"),
							},
							Limits: corev1.ResourceList{
								corev1.ResourceCPU:    resource.MustParse("500m"),
								corev1.ResourceMemory: resource.MustParse("256Mi"),
							},
						},
					}},
				},
			},
		},
	}
}

// waitReady waits until every scheduled agent pod is running, and fails
// fast on image pull or crash problems.
func (s *ConntrackSource) waitReady(ctx context.Context, ns string) ([]corev1.Pod, error) {
	deadline := time.Now().Add(s.opts.ReadyTimeout)
	cs := s.kc.Clientset
	for {
		ds, err := cs.AppsV1().DaemonSets(ns).Get(ctx, "npadvisor-agent", metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		list, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: agentLabel + "=npadvisor-agent"})
		if err != nil {
			return nil, err
		}
		running := 0
		for _, p := range list.Items {
			for _, st := range p.Status.ContainerStatuses {
				if w := st.State.Waiting; w != nil {
					switch w.Reason {
					case "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CrashLoopBackOff", "CreateContainerConfigError":
						return nil, fmt.Errorf("agent pod %s on %s: %s: %s", p.Name, p.Spec.NodeName, w.Reason, w.Message)
					}
				}
			}
			if p.Status.Phase == corev1.PodRunning {
				running++
			}
		}
		want := int(ds.Status.DesiredNumberScheduled)
		if want > 0 && running == want {
			return list.Items, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("only %d/%d agent pods running after %s", running, want, s.opts.ReadyTimeout)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// follow streams one agent's log and hands every event over.
func (s *ConntrackSource) follow(ctx context.Context, ns string, p corev1.Pod, handle func(string, agent.Event)) error {
	stream, err := s.kc.Clientset.CoreV1().Pods(ns).GetLogs(p.Name, &corev1.PodLogOptions{Follow: true}).Stream(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()
	sc := bufio.NewScanner(stream)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	node := p.Spec.NodeName
	for sc.Scan() {
		line := sc.Bytes()
		var probe struct {
			Agent string `json:"agent"`
			Error string `json:"error"`
		}
		if json.Unmarshal(line, &probe) == nil && probe.Agent != "" {
			if probe.Error != "" {
				return fmt.Errorf("agent failed to start: %s", probe.Error)
			}
			continue
		}
		var ev agent.Event
		if err := json.Unmarshal(line, &ev); err != nil || ev.Proto == "" {
			continue // not an event (e.g. a stray log line)
		}
		handle(node, ev)
	}
	if err := sc.Err(); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// resolver maps addresses to pods, nodes and services from informer caches.
type resolver struct {
	mu        sync.RWMutex
	pods      map[string]*corev1.Pod // pod IP -> pod (hostNetwork pods excluded)
	nodes     map[string]string      // node IP -> node name
	podCIDRs  []nodeCIDR
	apiserver map[string]bool // ClusterIPs of default/kubernetes
}

type nodeCIDR struct {
	node string
	cidr netip.Prefix
}

func newResolver() *resolver {
	return &resolver{pods: map[string]*corev1.Pod{}, nodes: map[string]string{}, apiserver: map[string]bool{}}
}

func (r *resolver) watch(f informers.SharedInformerFactory) {
	_, _ = f.Core().V1().Pods().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(o any) { r.setPod(o, false) },
		UpdateFunc: func(_, o any) { r.setPod(o, false) },
		DeleteFunc: func(o any) { r.setPod(o, true) },
	})
	_, _ = f.Core().V1().Nodes().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(o any) { r.setNode(o) },
		UpdateFunc: func(_, o any) { r.setNode(o) },
	})
	_, _ = f.Core().V1().Services().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(o any) { r.setService(o) },
		UpdateFunc: func(_, o any) { r.setService(o) },
	})
}

func (r *resolver) setPod(o any, deleted bool) {
	if t, ok := o.(cache.DeletedFinalStateUnknown); ok {
		o = t.Obj
	}
	p, ok := o.(*corev1.Pod)
	if !ok || p.Spec.HostNetwork {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ip := range p.Status.PodIPs {
		cur, exists := r.pods[ip.IP]
		switch {
		case deleted || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed:
			// Keep a finished pod's IP mapped until another pod takes it: a
			// job's connections are often reported right as it ends.
			if exists && cur.UID != p.UID {
				continue
			}
			if !exists {
				r.pods[ip.IP] = p
			}
		default:
			r.pods[ip.IP] = p
		}
	}
}

func (r *resolver) setNode(o any) {
	n, ok := o.(*corev1.Node)
	if !ok {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range n.Status.Addresses {
		if a.Type == corev1.NodeInternalIP || a.Type == corev1.NodeExternalIP {
			r.nodes[a.Address] = n.Name
		}
	}
	cidrs := n.Spec.PodCIDRs
	if len(cidrs) == 0 && n.Spec.PodCIDR != "" {
		cidrs = []string{n.Spec.PodCIDR}
	}
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			r.podCIDRs = append(r.podCIDRs, nodeCIDR{node: n.Name, cidr: p})
		}
	}
}

func (r *resolver) setService(o any) {
	svc, ok := o.(*corev1.Service)
	if !ok || svc.Namespace != "default" || svc.Name != "kubernetes" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ip := range svc.Spec.ClusterIPs {
		r.apiserver[ip] = true
	}
}

type resolved struct {
	ep   flow.Endpoint
	pod  *corev1.Pod
	node string // set when the address belongs to a node (or a node's pod-range gateway)
}

func (r *resolver) resolve(ip string) (resolved, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if p, ok := r.pods[ip]; ok {
		return resolved{pod: p, ep: flow.Endpoint{
			Kind: flow.KindPod, IP: ip, Namespace: p.Namespace,
			Workload: p.Name, WorkloadKind: "Pod", PodName: p.Name,
			Labels: copyMap(p.Labels),
		}}, true
	}
	if n, ok := r.nodes[ip]; ok {
		return resolved{node: n, ep: flow.Endpoint{Kind: flow.KindExternal, IP: ip}}, true
	}
	if a, err := netip.ParseAddr(ip); err == nil {
		for _, c := range r.podCIDRs {
			if c.cidr.Contains(a) {
				// In a node's pod range but not a pod: the node's bridge or
				// gateway address (traffic from the node itself), or a pod
				// that is already gone.
				return resolved{node: c.node, ep: flow.Endpoint{Kind: flow.KindExternal, IP: ip}}, false
			}
		}
	}
	return resolved{ep: flow.Endpoint{Kind: flow.KindExternal, IP: ip}}, true
}

func (r *resolver) isAPIServer(ip string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.apiserver[ip]
}

// convert turns an agent event seen on `node` into a flow, deduplicating
// connections that crossed several nodes: a connection is kept on the node
// of its source pod, or of its destination pod when the source is not a pod.
func (r *resolver) convert(node string, ev agent.Event) (flow.Flow, SkipReason) {
	if ev.SrcPort == 0 && ev.DstPort == 0 {
		return flow.Flow{}, SkipNoPort
	}
	dstIP, dstPort := ev.Dst, ev.DstPort
	if ev.ReplySrc != "" && ev.ReplySrc != ev.Dst {
		dstIP, dstPort = ev.ReplySrc, ev.ReplySrcPort // DNAT: the real backend
	}

	src, srcKnown := r.resolve(ev.Src)
	dst, dstKnown := r.resolve(dstIP)

	var owner string
	switch {
	case src.pod != nil:
		owner = src.pod.Spec.NodeName
	case dst.pod != nil:
		owner = dst.pod.Spec.NodeName
	case !srcKnown || !dstKnown:
		return flow.Flow{}, SkipUnknownIP
	default:
		return flow.Flow{}, SkipNodeToNode
	}
	if owner != node {
		return flow.Flow{}, SkipOtherNode
	}
	if src.pod == nil && src.node == node {
		return flow.Flow{}, SkipHostIngress // kubelet probes, node-local agents
	}
	if (!srcKnown && src.pod == nil) || (!dstKnown && dst.pod == nil) {
		return flow.Flow{}, SkipUnknownIP
	}

	// Name the special identities the way the Hubble source does.
	if dst.pod == nil {
		switch {
		case r.isAPIServer(ev.Dst):
			dst.ep.Entities = []string{"kube-apiserver"}
		case dst.node == node:
			dst.ep.Entities = []string{"host"}
		case dst.node != "":
			dst.ep.Entities = []string{"remote-node"}
		}
	}
	if src.pod == nil && src.node != "" {
		src.ep.Entities = []string{"remote-node"}
	}

	return flow.Flow{
		Src:       src.ep,
		Dst:       dst.ep,
		Port:      int32(dstPort),
		Protocol:  ev.Proto,
		Count:     1,
		FirstSeen: ev.Time,
		LastSeen:  ev.Time,
	}, SkipNone
}
