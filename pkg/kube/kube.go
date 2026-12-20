// Package kube holds the small amount of Kubernetes plumbing npadvisor needs:
// building a client from kubeconfig and port-forwarding to a Service.
package kube

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"
)

// Config selects the cluster to talk to.
type Config struct {
	Kubeconfig string // empty: default loading rules ($KUBECONFIG, ~/.kube/config, in-cluster)
	Context    string
}

// Client bundles the REST config and the typed clientset.
type Client struct {
	REST      *rest.Config
	Clientset kubernetes.Interface
	// Context is the kubeconfig context in use ("" when in-cluster).
	Context string
}

// NewClient builds a client from kubeconfig (or in-cluster config).
func NewClient(c Config) (*Client, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if c.Kubeconfig != "" {
		rules.ExplicitPath = c.Kubeconfig
	}
	overrides := &clientcmd.ConfigOverrides{CurrentContext: c.Context}
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides)
	cfg, err := loader.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	ctxName := c.Context
	if ctxName == "" {
		if raw, err := loader.RawConfig(); err == nil {
			ctxName = raw.CurrentContext
		}
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Client{REST: cfg, Clientset: cs, Context: ctxName}, nil
}

// PortForwardService forwards a random local port to a ready pod behind the
// Service, on the pod port the service port targets. It returns the local
// address and runs until ctx is cancelled.
func (c *Client) PortForwardService(ctx context.Context, namespace, service string, servicePort int32) (string, error) {
	svc, err := c.Clientset.CoreV1().Services(namespace).Get(ctx, service, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	var target *intstr.IntOrString
	for _, p := range svc.Spec.Ports {
		if servicePort == 0 || p.Port == servicePort {
			t := p.TargetPort
			if t.Type == intstr.Int && t.IntVal == 0 {
				t = intstr.FromInt32(p.Port)
			}
			target = &t
			break
		}
	}
	if target == nil {
		return "", fmt.Errorf("service %s/%s has no port %d", namespace, service, servicePort)
	}
	pods, err := c.Clientset.CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{
		LabelSelector: labels.SelectorFromSet(svc.Spec.Selector).String(),
	})
	if err != nil {
		return "", err
	}
	var pod *corev1.Pod
	for i := range pods.Items {
		if isReady(&pods.Items[i]) {
			pod = &pods.Items[i]
			break
		}
	}
	if pod == nil {
		return "", fmt.Errorf("no ready pod behind service %s/%s", namespace, service)
	}
	podPort, err := resolveTargetPort(pod, *target)
	if err != nil {
		return "", err
	}
	return c.PortForwardPod(ctx, namespace, pod.Name, podPort)
}

// PortForwardPod forwards a random local port to the pod port.
func (c *Client) PortForwardPod(ctx context.Context, namespace, pod string, port int32) (string, error) {
	transport, upgrader, err := spdy.RoundTripperFor(c.REST)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(c.REST.Host)
	if err != nil {
		return "", err
	}
	u.Path = fmt.Sprintf("%s/api/v1/namespaces/%s/pods/%s/portforward", u.Path, namespace, pod)
	dialer := spdy.NewDialer(upgrader, &http.Client{Transport: transport}, http.MethodPost, u)

	ready := make(chan struct{})
	fw, err := portforward.NewOnAddresses(dialer, []string{"127.0.0.1"},
		[]string{"0:" + strconv.Itoa(int(port))}, ctx.Done(), ready, io.Discard, io.Discard)
	if err != nil {
		return "", err
	}
	errCh := make(chan error, 1)
	go func() { errCh <- fw.ForwardPorts() }()
	select {
	case <-ready:
	case err := <-errCh:
		return "", fmt.Errorf("port-forward to %s/%s: %w", namespace, pod, err)
	case <-ctx.Done():
		return "", ctx.Err()
	}
	ports, err := fw.GetPorts()
	if err != nil || len(ports) == 0 {
		return "", fmt.Errorf("port-forward to %s/%s: no local port", namespace, pod)
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(ports[0].Local))), nil
}

func isReady(p *corev1.Pod) bool {
	if p.Status.Phase != corev1.PodRunning || p.DeletionTimestamp != nil {
		return false
	}
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

func resolveTargetPort(p *corev1.Pod, t intstr.IntOrString) (int32, error) {
	if t.Type == intstr.Int {
		return t.IntVal, nil
	}
	for _, c := range p.Spec.Containers {
		for _, cp := range c.Ports {
			if cp.Name == t.StrVal {
				return cp.ContainerPort, nil
			}
		}
	}
	return 0, fmt.Errorf("pod %s has no container port named %q", p.Name, t.StrVal)
}
